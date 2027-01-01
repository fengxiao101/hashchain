"""A node: chain on disk, pending transactions, mining, and sync with peers.

Peers and clients are hostile. Every request has a size limit and a timeout,
and everything received is decoded strictly and validated in full before use.

What is not here: talking over the network (net.py), the rules for waiting
payments (pool.py), files (files.py, store.py, witness.py), and which
strangers to talk to (peers.py).
"""

import contextlib
import fcntl
import heapq
import json
import os
import random
import struct
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import replace

from . import effort, files, net, sig
from .chain import (
    MAX_BLOCK_BYTES,
    NO_WORK,
    STATE_ALWAYS,
    ZERO_HASH,
    Block,
    CannotCheck,
    Chain,
    Header,
    Invalid,
    Orphan,
    Newer,
    Params,
    TooEarly,
    Tx,
    account_key,
    aggregate_block,
    check_header,
    in_a_row,
    sound_but_for_work,
    check_witnesses,
    entry_proof,
    mine,
    replaced_signatures,
    tx_root,
    verify_tx,
    witness_commitment,
    work_of,
)
from .light import (
    MAX_HEADERS_PER_REPLY,
    NEWER_BY,
    OUTDATED,
    STOP_BY,
    Way,
    count_unseen,
    decode_header,
    to_outweigh,
)
from .light import steady as stopwatch
from .encoding import HASH_LEN, DecodeError, H
from .net import SMALL, http_json
from .notary import MOST_FILE, MOST_WORDS, Notaries, Roll, Word, decode_all
from .peers import MAX_SHARED, AddressBook, parse_peer
from .pool import FULL, MAX_BYTES, SAME, TAKEN, Pool
from .relay import (
    AHEAD_BLOCKS,
    AHEAD_BYTES,
    BATCH_BYTES,
    OFFER_MAX,
    Ahead,
    Courier,
    Parcel,
    Recent,
    fetch,
    mark,
    names,
    pack,
    put_together,
    unpack,
)
from .state import valid_key
from .shelf import Shelf, rules_digest
from .state import Gone, StateDamaged
from .store import PIECE_BYTES, Damaged, DiskBlocks
from .witness import KeptSignatures

RETAIN_WITNESSES = 2000  # merged blocks whose replaced signatures stay in memory
AUDIT_MODES = ("off", "report", "strict")
SYNC_MAX_BLOCKS = 5000  # blocks fetched from one peer in one round
SYNC_WALK_SECONDS = 1800  # how long one look along a peer's headers may take
SYNC_FREE_WORK = 2  # and the seconds of memory-hard work they may cost us
SYNC_FREE_HEADERS = 1000  # headers a peer may show in a round for nothing
SYNC_RETRIES = (0.2, 0.5, 1.0)  # seconds before asking again for headers that did not come
ALONE_SECONDS = 360  # with no word from any neighbour for so long, a node is alone (one may be left
# alone for SYNC_PAUSE_MAX on purpose)
SYNC_PAUSE_MAX = 300  # a peer whose chain is less than it claims is left alone this long
SYNC_REST_MAX = 3600  # and this long at most if its headers took long to look at (memory-hard work)
MAX_PUSH_DEPTH = 100  # a pushed block this far below the tip is refused
PROOF_DEPTH = 256  # balance proofs are served for this many recent blocks
SYNC_INTERVAL = 2.0
TEMPLATE_SECONDS = 2  # a miner takes in new payments at most this often
POOL_FILE_MAX = 2 * MAX_BYTES  # past this the pool's file is written afresh
VERIFY_SLOTS = 4  # signature checks run at once on behalf of strangers
COMING_EACH = 0.05  # and no longer than this for each payment lacking: few are soon sent twice
COMING_SECONDS = 2  # at most so long is a block awaited from one neighbour before another is asked
WANTED_SECONDS = 60  # a block that enough notaries signed should be here by then
SILENT = 60  # blocks after which it is said that notaries have agreed on none of them
KEEP_LEAST = 1000  # signatures are never forgotten before a block lies this deep
FORGET_EVERY = 60  # seconds between looks for old signatures to forget
GONE_PATIENCE = 30  # seconds without a block from anybody before that is said
FORGET_PAUSE_MAX = 3600  # and at most, after tries that failed
UNDONE_BLOCKS = 6  # so many blocks undone at once are no ordinary race (the wallet's SHALLOW)
UNDONE_SECONDS = 86400  # how long it is told
UNDONE_LATE = 12  # blocks after which one that is not mined again is named too
UNDONE_WATCHED = 10_000  # payments that were undone and may be replaced yet
OLD_GONE = (
    "the neighbours that are ahead no longer have the signatures of the blocks this node needs, "
    "and without them it cannot check those. Name one more --peer that keeps them all"
)
FEW = 3  # so many blocks behind, the payments of the next are mostly here already
BATCH_SECONDS = 3  # how long payments that came in one message are looked at
LANE_WAIT = 4.0  # the same for one in the slow lane, whose turn comes later
BROKEN = "this block breaks a rule"
VERIFY_WAIT = 2.0  # seconds a submitted payment waits for a slot before "busy"
STRIKES = 8  # free-to-make invalid submissions tolerated from one address
LACKS_SECONDS = 600  # how long a peer that lacks a block is not asked for it again
CLOCK_SLOW = 3  # so many blocks that the clock does not allow yet are no accident
HEARD_SECONDS = 60  # after a start, how long to say "not known" before a peer is heard
STRANDED_BLOCKS = 30  # for so long is what a fork made impossible tried again
STRANDED_BYTES = 8 * 1024 * 1024
MAX_BEYOND = 64  # peers of which it is kept that they go on past our clock
MAX_CHASED = 8  # peers looked at often at one time
STRIKE_SECONDS = 60  # how long that address is then refused
TOIL_SECONDS = 1.0  # time under the lock spent on refusing one address, before the same
REFUSALS = 2000  # signed payments refused lately, and why
POOL_TAG = b"HCPOOL2\n"  # starts the pool's file, followed by its marker
ANNOUNCE_SECONDS = 300  # how often a node tells a peer where it is
POOL_RESEND_SECONDS = 20  # about how often pending payments are offered to peers again
RESEND_MAX = 40  # pending payments offered again in one round
WITNESS_RETRY_SECONDS = 5  # pause before asking peers again for a block's replaced signatures
MAX_HEADER_REPLY = 500_000  # bytes of one answer with headers: 500 take half of that
BAD_BLOCK_SECONDS = 60  # how long a block whose signatures failed is refused unread


class _Gone(Exception):
    """A peer has no whole copy of a block that it shows."""


class _Ours(Exception):
    """Something of this machine's own failed while a peer's block was being
    stored. The peer is not to blame."""


class Node:
    # Policy, not a chain rule: the least fee this node relays or mines, in
    # coin units per 1,000 bytes. At 1 it was no floor at all: one block's
    # reward could have filled every block for eleven days.
    MIN_FEE_RATE = 100

    def __init__(
        self,
        params: Params,
        datadir: str = None,
        peers=(),
        clock=time.time,
        aggregate_min: int = None,
        audit: str = "report",
        prove_first: bool = False,
        discover: bool = False,
        advertise: str = None,
        allow_private_peers: bool = False,
        full_check: bool = False,
        keep_signatures: int = None,
        mining_threads: int = 1,
        answer_secret: bytes = None,
        notaries: Notaries = None,
        peer_secrets: dict = None,
    ):
        if audit not in AUDIT_MODES:
            raise ValueError("audit must be off, report or strict")
        if keep_signatures is not None and (
            keep_signatures < KEEP_LEAST or params.aggregation or not datadir
        ):
            raise ValueError(
                f"signatures are kept for at least {KEEP_LEAST} blocks; it takes a data folder, "
                "and does not go together with aggregation"
            )
        if params.memory_mb and not effort.available():
            raise RuntimeError(
                "this network's work needs scrypt, which this Python does not have (Apple's own "
                "has not); use another Python"
            )
        if not 1 <= mining_threads <= 1024:
            raise ValueError("mining_threads must be from 1 to 1024")
        self._answer_secret = answer_secret  # shared with the owner's wallet: see net.http_json
        self._peer_secrets = dict(peer_secrets or {})  # node of a friend -> what the two share
        self.mining_threads = mining_threads  # only used where the work needs memory
        self.keep_signatures = keep_signatures  # blocks deeper than this lose theirs; None: none do
        self.params = params
        self.aggregate_min = aggregate_min  # miner policy: merge signatures from this many up
        # What to do about signatures that a block's proof replaced:
        #   off     trust the proof alone
        #   report  also fetch and check the signatures when possible, and count
        #   strict  refuse any merged block whose signatures cannot be checked
        self.audit = audit
        self.witnesses = OrderedDict()  # block hash -> replaced signatures
        self.audited = set()  # merged blocks whose signatures we checked
        self.merged = set()  # blocks that carry a proof
        self._proof_cache = sig.ProofCache() if params.aggregation else None
        self._proof_thread = None
        self.prove_first = prove_first  # miner policy: wait for a proof instead of mining meanwhile
        self.last_proof_error = None
        self.last_mining_error = None
        self.last_disk_error = None  # shown in /status: the operator must see it
        self.last_check_error = None  # the same, when signatures cannot be checked
        self.undone = None  # what changed in history of late: see _note_undone
        self._undone_txs = {}  # txid -> what _note_undone wants to know of one not yet decided
        self.unchecked = set()  # stored blocks whose signatures are gone, with full_check
        self.last_forget_error = None
        # neighbours without a whole copy of a block we need: first, last
        self._gone_since = self._gone_at = None
        self.rechecked = 0  # stored blocks whose signatures were verified at start
        self._kept = None  # signatures on disk, on networks with aggregation
        self._lock_fd = None
        self._store = None
        if datadir:
            os.makedirs(datadir, exist_ok=True)
            # Two nodes appending to one folder would corrupt it.
            self._lock_fd = files.open_ordinary(
                os.path.join(datadir, "LOCK"), os.O_WRONLY | os.O_CREAT
            )
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(self._lock_fd)
                raise RuntimeError("data folder is in use by another node") from None
        self._opened = False  # whether what is stored has been read
        self._open_chain(clock, datadir, afresh=full_check)
        # to a block that we must have and have not: see _wanted
        self._way = Way(params.anchor) if params.anchor else None
        # whom the operator goes by, and what they said (None: by work alone)
        self.notaries = notaries
        if notaries:
            notaries.rules = params.edition_at
        # what is wrong, if they signed a history that leaves the one they had settled
        self.split = None
        self.roll = Roll(notaries) if notaries else None  # what they ask and answer each other
        self._wanted_since, self._heard_all, self._lost = None, {}, None
        self._settled_new, self._notary_keeping = False, threading.Lock()
        self._notary_path = os.path.join(datadir, "notary.dat") if datadir else None
        # neighbour -> edition of the rules its network began with, if that is all that differs
        self._began = {}
        self.peers = list(peers)  # the operator's own peers: always used, never dropped
        # Finding more peers (off unless asked for). Addresses learned from
        # others are hostile input; peers.py holds the rules for them.
        self.discover = discover
        self.advertise = advertise
        if advertise is not None and parse_peer(advertise, allow_private_peers) is None:
            raise ValueError("--advertise must be http://IP:port, an address others can reach")
        self.book = AddressBook(self.peers, allow_private_peers)
        self._peer_threads = {}
        self._chosen = None  # (operator peers, the set chosen for this round)
        self._out = {}  # peer -> Courier: what is waiting to be sent to it
        self._recent = Recent()  # payments seen lately, to put blocks together from
        self._coming = OrderedDict()  # block hash -> when somebody was first asked for it
        self._unwanted = OrderedDict()  # mark of a payment refused lately -> (tip, pool) then
        self._announced = {}  # peer -> when we last told it where we are
        self._bad_blocks = OrderedDict()  # block hash -> (when it failed, why)
        self._damaged = set()  # stored blocks found damaged, to be had again from a peer
        self._lacks = {}  # (peer, such a block it does not have) -> when to ask it again
        # blocks pushed that joined nothing here
        self._strays, self._stray = (0, threading.Condition())
        self._chased = set()  # peers that could not place a block of ours: looked at often just now
        self.other_rules = set()  # stored blocks that do not follow the rules of their height
        # peer -> (work, height, when noticed, first of later rules) of its chain, if that goes on
        # past ours with blocks that our clock, or this software, does not allow
        self._beyond = {}
        # (sender, number) -> (payment, up to which height it is kept)
        self._stranded = OrderedDict()
        # whether any peer has shown its chain since then
        self._heard, self._born = (False, stopwatch())
        self._heard_at = self._news_at = self._born  # when one last did, and when a block last came
        self._others = set()  # the operator's own peers that turned out to be of another network
        self._visited = set()  # peers whose chain is being read at this moment
        # peers whose line broke while we looked at their headers, since they last gave a block
        self._broke = set()
        self._rests = {}  # peer -> (left alone until, for how long): it wasted our time
        self._pool_path = None
        self._pool_fd = None
        self._pool_saved = None  # the pool's version when it was last written whole
        self._witness_misses = OrderedDict()  # block hash -> when no peer had its signatures
        self.lock = threading.RLock()
        self.pool = Pool(params, self.MIN_FEE_RATE)
        self._verify_slots = threading.BoundedSemaphore(VERIFY_SLOTS)
        self._counts = {}  # what /status counts, kept until the tip moves
        self._strikes = {}  # sender address -> [count, time of first strike]
        self._toil = {}  # sender address -> [seconds spent refusing it, since when]
        self._refusals = OrderedDict()  # payment id -> (tip, pool version, why)
        self._pool_marker = b""
        self._lane = net.Turns()  # for senders with strikes
        self._running = False
        self._stopped = False
        self._threads = []
        self._server = None
        if datadir:
            try:
                self._open_folder(datadir, full_check)
            except BaseException:
                self._close_files()  # let go of the folder, or no later start could have it
                raise

    def _open_chain(self, clock, datadir: str, afresh: bool) -> None:
        """A chain with nothing in it yet. `afresh`: whatever there is on the
        disk about balances is thrown away, and worked out from the blocks."""
        params, shelf = self.params, None
        if datadir:
            if self._store:
                self._store.close()
            self._store = DiskBlocks(
                os.path.join(datadir, "blocks.dat"),
                lambda raw: Block.decode(raw, params.max_txs, params.aggregation),
                network_id=params.chain_id,
                older_ids=params.older_ids(),
                by_rules=params.ids_by_rules(),
                decode_slim=lambda raw: Block.read_slim(raw, params.max_txs),
                piece_bytes=PIECE_BYTES if self.keep_signatures else None,
            )
            shelf = Shelf(os.path.join(datadir, "state.dat"), params.chain_id, rules_digest())
            if afresh:
                shelf.renew()
        self.chain = Chain(params, clock, blocks=self._store, shelf=shelf)

    def _open_folder(self, datadir: str, full_check: bool) -> None:
        params = self.params
        # Stored blocks go back through full validation: disk is not trusted.
        if params.aggregation:
            self._kept = KeptSignatures(os.path.join(datadir, "witness.dat"), params.max_txs)

        def accept(block, sealed):
            if block.hash in self.chain.headers:
                return None  # a second copy of a block we hold: not a fault
            prev = block.header.prev
            if prev in self.chain.left_out or prev in self.chain.after_those:
                self.chain.after_those[block.hash] = prev
            else:  # (at once: a checkpoint may come before the last of them is read)
                self.chain.left_out.add(block.hash)
            return look_at(block, sealed)

        def look_at(block, sealed):
            if block.header.edition != params.edition_at(block.header.height):
                # Stored by another release, before or after a change of the
                # rules that one of the two did not know.
                self.other_rules.add(block.hash)
                return False
            # A strict node never rests on a proof alone, and that holds
            # for what is already on its disk too: a stored block whose
            # replaced signatures it cannot check is refused, exactly as
            # it would be on arrival.
            if block.proof and self.audit == "strict":
                for signatures in self._kept.sets(block.hash):
                    if check_witnesses(block, signatures):
                        self._remember_witnesses(block.hash, signatures)
                        break
                else:
                    return False
            # A block under this node's own seal was verified in full
            # when it was stored; its signatures are not checked again
            # unless the operator asks for that.
            # (There is nothing left to check of one whose signatures were
            # forgotten: without the seal it is refused.)
            if full_check and block.forgotten:  # nothing to check it by, and that was asked for
                self.unchecked.add(block.hash)
                if self.keep_signatures is None or not effort.enough(
                    block.header, params.memory_mb
                ):
                    return False
            trusted = sealed and (not full_check or bool(block.forgotten))
            if not (self.chain.resuming and not trusted):  # (else it waits, and comes once more)
                self.rechecked += not trusted
            added = self.chain.add_block(block, signatures_checked=trusted)
            if added and block.proof:
                self.merged.add(block.hash)
            return added

        self._self_test()
        try:
            self._store.load(accept, doubt=full_check and self.keep_signatures is None)
            whole = not self.chain.resuming
        except StateDamaged:
            whole = False
        if not whole:
            # The balances on the disk are damaged, or of a block that is not
            # there (any more). Once more, then, from the blocks alone.
            first = self._store
            self._open_chain(self.chain._clock, datadir, afresh=True)
            self.rechecked = 0
            self._store.load(accept, doubt=False)
            self._store.repaired = self._store.repaired or first.repaired
            self._store.sealed_now += first.sealed_now
        self._opened = True
        self._load_statements()
        self._pool_path = os.path.join(datadir, "pool.dat")
        self._load_pool()
        if self._kept:
            # Only the newest sets are kept in memory, so only those are
            # checked here (a strict node checked every one above).
            # Whatever is held now, what must be held afterwards is the
            # NEWEST sets of the best chain, in chain order.
            newest = [h for h in self.chain.main if h in self._kept][-RETAIN_WITNESSES:]
            held, self.witnesses = self.witnesses, OrderedDict()
            for block_hash in newest:
                if block_hash in held:
                    self.witnesses[block_hash] = held[block_hash]
                    continue
                block = self.chain.blocks[block_hash]
                for signatures in self._kept.sets(block_hash):
                    if check_witnesses(block, signatures):
                        self._remember_witnesses(block_hash, signatures)
                        break

    # ---- storage -------------------------------------------------------

    @staticmethod
    def _self_test() -> None:
        """Refuse to start if this machine cannot check signatures.

        Verification fails closed, so with OpenSSL missing or broken every
        stored block would look invalid. Better to stop and say so.
        """
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "selftest.pem")
                sig.generate_key(path)
                suite_id, pubkey = sig.public_key(path)
                ok = sig.verify(suite_id, pubkey, b"self-test", sig.sign(path, b"self-test"))
        except (sig.SignatureError, OSError) as error:
            raise RuntimeError(f"cannot check signatures on this machine: {error}") from None
        if not ok:
            raise RuntimeError(
                "cannot check signatures on this machine: OpenSSL did not verify its own "
                "signature"
            )

    def _remember_witnesses(self, block_hash: bytes, signatures: list) -> None:
        self.witnesses[block_hash] = signatures
        self.audited.add(block_hash)
        while len(self.witnesses) > RETAIN_WITNESSES:
            self.witnesses.popitem(last=False)

    def _find_witnesses(self, block: Block, source: str = None, ask_peers: bool = True):
        """The signatures this block's proof replaced, from our own pending
        pool if we saw the transactions, else from a peer. Unchecked."""
        unsigned = [t for t in block.txs if t.suite == sig.LEAN_SUITE and not t.sig]
        with self.lock:
            found = []
            for tx in unsigned:
                pending = self.pool.get((tx.sender, tx.nonce))
                if pending is None or pending.txid != tx.txid or not pending.sig:
                    break
                found.append(pending.sig)
            if len(found) == len(unsigned):
                return found
        if not ask_peers:
            return None
        for peer in [source] if source else self.targets():
            try:
                _, reply = http_json("GET", f"{peer}/witness/{block.hash.hex()}")
                signatures = [bytes.fromhex(s) for s in reply["witnesses"]]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if len(signatures) == len(unsigned):
                return signatures
        return None

    # ---- accepting transactions and blocks -----------------------------

    def _judge(self, tx: Tx) -> None:
        """The checks that need no signature."""
        why = self._refusals.get(tx.txid)
        if why and why[:2] == (self.chain.tip, self.pool.version):
            raise Invalid(why[2])  # signed, and refused a moment ago
        self.pool.judge(tx, self.chain.state(), self.chain.height + 1, signed=False)

    @contextmanager
    def _at_cost_of(self, source: str, held: list):
        """The node's lock, with the time it was held added to `held`, and
        kept against `source` if the answer was no."""
        with self.lock:
            begun = time.monotonic()
            try:
                yield
            except Invalid:
                if source:
                    if len(self._toil) > 10_000:
                        self._toil.clear()
                    toil = self._toil.setdefault(source, [0.0, begun])
                    toil[0] += time.monotonic() - begun
                raise
            finally:
                held.append(time.monotonic() - begun)

    @contextmanager
    def _slow_lane(self, source: str):
        """One at a time, for all who are in it, each address in its turn.
        (With one queue for everybody, a stranger who kept it full shut out
        an honest peer that he had got into it.)"""
        if not self._lane.enter(source, LANE_WAIT):
            raise Invalid("node is busy checking signatures; try again")
        held = []
        try:
            yield held
        finally:  # the lock left free for four times as long as it was held
            time.sleep(min(1.0, 4 * sum(held)))
            self._lane.leave()

    def submit_tx(self, tx: Tx, penalised: bool = False, source: str = None) -> None:
        """Add a transaction to the pending pool. Raises Invalid.

        Security: a signature check runs a separate program and is by far
        the dearest thing a stranger can ask of us. So the free checks run
        first, the signature is then checked WITHOUT holding the node's lock
        (a flood must not freeze mining, sync and every other request), and
        only a few such checks run at once.
        """
        if penalised:
            # A sender address that has earned strikes is not shut out: other
            # people may share it (everyone on this machine is 127.0.0.1).
            # Its submissions go through a lane of their own instead, so its
            # junk can no longer crowd anyone else's checks.
            with self._slow_lane(source) as held:
                with self._at_cost_of(None, held):
                    self._judge(tx)
                if not self._good(tx):
                    raise Invalid("bad signature")
                self._take(tx, None, held)
            return
        with self._at_cost_of(source, []):
            self._judge(tx)
        if not self._verify_slots.acquire(timeout=VERIFY_WAIT):
            raise Invalid("node is busy checking signatures; try again")
        try:
            good = self._good(tx)
        finally:
            self._verify_slots.release()
        if not good:
            raise Invalid("bad signature")
        self._take(tx, source, [])

    def _take(self, tx: Tx, source: str, held: list) -> None:
        # The chain or the pool may have moved during the check, so every
        # rule is applied again.
        with self._at_cost_of(source, held):
            if self._stopped:
                raise Invalid("node is stopping")  # its file is closed: it would be forgotten
            try:
                self.pool.add(tx, self.chain.state(), self.chain.height + 1)
            except Invalid as error:
                self._refusals[tx.txid] = (self.chain.tip, self.pool.version, str(error))
                while len(self._refusals) > REFUSALS:
                    self._refusals.popitem(last=False)
                raise
            self._note_payment(tx)
            self._recent.add(tx)
            # Under the lock, so that peers are told in the order accepted.
            self._tell_peers("/tx", {"tx": tx.encode().hex()})

    def _work_first(self, header: Header, earned: bool, source: str = None) -> None:
        """Do the work of a header that a stranger sent, if it needs memory:
        after every cheap rule, and never under the lock. Then it counts as
        done for all who look at that header later. Whoever sent junk before
        waits in the slow lane."""
        if (
            not effort.known(header.hash, self.params.memory_mb)
            and header.hash not in self.chain.headers
        ):
            # (One of our own, just mined, is known. It once waited here
            # behind a crowd of strangers with junk.)
            with self.lock:
                with contextlib.suppress(TooEarly, Newer):  # (said once its work is known)
                    self._look_at_head(header, earned, work_done=True)
            with self._slow_lane(source) if source and self.refused(source) else self._verify_slots:
                if not effort.enough(header, self.params.memory_mb):
                    raise Invalid(NO_WORK)

    def _look_at_head(self, header: Header, earned: bool, work_done: bool = False) -> bool:
        """Every rule that a header can break, and whether we want the block
        at all, before anything dearer is done for it. Raises Invalid,
        Orphan or Newer. True if we have the block already. (Under the lock.)"""
        chain = self.chain
        # The same invalid block sent again must not buy another round
        # of signature checks. Remembered briefly, not for good: a check
        # can also fail because this machine's OpenSSL hiccupped.
        failed_at, why = self._bad_blocks.get(header.hash, (None, None))
        if failed_at is not None:
            if time.monotonic() - failed_at < BAD_BLOCK_SECONDS:
                raise Invalid(why)
            del self._bad_blocks[header.hash]
        if header.hash in chain.headers:
            return True
        # Proof-of-work at the required difficulty included.
        check_header(self.params, header, chain._header, int(chain._clock()), work_done)
        # Height is not work. A side chain of easy blocks can keep
        # pace with our height for almost nothing, so a pushed block
        # must also carry total work close to ours to be stored.
        floor = chain.work[chain.main[max(0, chain.height - MAX_PUSH_DEPTH)]]
        if not earned and chain.work[header.prev] + work_of(header.target) < floor:
            raise Invalid(
                "too little work behind this block; this node accepts it only through sync"
            )
        # (A child of one of our last few blocks is never refused for
        # that. The way to their balances is short, and without them
        # there would be no next block: not even our own.)
        parent = chain.headers[header.prev]
        near = (
            parent.height > chain.height - STATE_ALWAYS
            and parent.height <= chain.height
            and chain.main[parent.height] == header.prev
        )
        if not earned and not near and chain.held(header.prev) is None:
            raise Invalid("too far below the tip; this node accepts it only through sync")
        return False

    def submit_block(
        self,
        block: Block,
        relay: bool = True,
        witnesses: list = None,
        source: str = None,
        earned: bool = False,
        loose: bool = False,
    ) -> bool:
        """Validate and store a block. Returns False if already known.
        With `loose` it may be on the disk only a little later.

        A block far below the tip is refused unless `earned`: it arrived
        through sync, which has already seen that its branch outweighs ours.
        Otherwise old blocks, cheap to mine at early difficulty, could be
        pushed at us without limit and stored for ever.

        For a block whose proof replaced signatures, also try to obtain those
        signatures and check each one directly, unless auditing is off. In
        strict mode a merged block that cannot be audited is refused, so this
        node never depends on the proof system alone.
        """
        if len(block.encode()) > MAX_BLOCK_BYTES:  # (one put together was never measured)
            raise Invalid("block too large")
        if not earned and block.header.height + MAX_PUSH_DEPTH < self.chain.height:
            raise Invalid("too far below the tip; this node accepts it only through sync")
        self._work_first(block.header, earned)
        with self.lock:
            known = self._look_at_head(block.header, earned)
            if not known:
                self._check_body(block)
        if not known:
            self._check_signatures(block)
        checked = None
        if block.proof and self.audit != "off":
            checked = self._audit_block(block, witnesses, source)
        with self.lock:
            if self._store:
                self._store.loose = loose
            try:
                added = self.chain.add_block(block)
            except Invalid as error:
                if "aggregate proof" in str(error):
                    self._remember_bad(block.hash, str(error))
                raise
            finally:
                if self._store:
                    self._store.loose = False
            if not added:
                return False
            self._news_at = stopwatch()
            self._gone_since = None  # somebody has whole blocks for us, then
            for tx in block.txs if not block.agg else ():
                self._recent.add(tx)
            if block.proof:
                self.merged.add(block.hash)
            if checked is not None:
                self._remember_witnesses(block.hash, checked)
                if self._kept:
                    self._try_disk(lambda: self._kept.add(block.hash, checked))
            # The block is stored and the tip has moved. Nothing after this
            # may stop it from being passed on. First what the new chain
            # has used up goes, so that there is room for what comes back
            # from the losing blocks; then every queue is looked at.
            self._tip_moved(self.chain.dropped + self._settle())
            if self._settled_new:  # a block came of which enough had been heard before
                self._settled_new = False
                self._keep_statements()
        if relay:
            self._tell_peers("/block", Parcel(block))
        return True

    def _check_body(self, block: Block) -> None:
        """Everything that costs no signature check comes first: the body must be the one this
        header commits to, and every rule but the signatures must hold, down to the state root. One
        mined header then buys one body's worth of checks, and not a replay of the hundred blocks
        before it."""
        if (
            len(block.txs) > self.params.max_txs
            or block.header.tx_root != tx_root(block.txs)
            or block.header.wit_root != witness_commitment(block)
        ):
            raise Invalid("transaction or signature root mismatch")
        # From here on the body is known to be the header's own, so
        # a fault is this block's for good. (Before, it might be
        # that of somebody who sent an honest header with junk.)
        try:
            self.chain.work_through(block, check_sig=False)
        except Invalid as error:
            self._remember_bad(block.hash, f"{BROKEN}: {error}")
            raise Invalid(f"{BROKEN}: {error}") from None

    def _check_signatures(self, block: Block) -> None:
        """Before taking the lock for the block itself. Results are remembered, so validation under
        the lock is quick."""
        for tx in block.txs:
            if tx.sig:
                with self._verify_slots:
                    good = self._good(tx)
                if not good:
                    self._remember_bad(block.hash, "bad signature")
                    raise Invalid("bad signature")

    def _audit_block(self, block: Block, witnesses, source: str):
        """The signatures that this block's proof replaced, each checked directly, or None."""
        with self.lock:
            worth_it = (
                block.hash not in self.chain.blocks
                and block.header.prev in self.chain.blocks
                and effort.enough(block.header, self.params.memory_mb)
            )
        if not worth_it:
            return None
        if witnesses is None:
            # Asking every peer costs eight requests. The same block
            # sent again must not buy another round at once. (Not
            # finding them does not make the block invalid, so this
            # is only a pause in looking, never a refusal.)
            with self.lock:
                missed = self._witness_misses.get(block.hash)
                # Through sync one named peer is asked, which is cheap
                # and may well have them: no pause there.
                recent = (
                    source is None
                    and missed is not None
                    and time.monotonic() - missed < WITNESS_RETRY_SECONDS
                )
            # Our own pending pool costs nothing and is always tried.
            witnesses = self._find_witnesses(block, source, ask_peers=not recent)
            if witnesses is None and not recent:
                with self.lock:
                    self._witness_misses[block.hash] = time.monotonic()
                    while len(self._witness_misses) > 1000:
                        self._witness_misses.popitem(last=False)
        if witnesses is not None and check_witnesses(block, witnesses):
            return witnesses
        if self.audit == "strict":
            raise Invalid("cannot check the signatures this block's proof replaced")
        return None

    def _tip_moved(self, dropped: list) -> None:
        """What follows from a new block, or from another chain in the place
        of ours, which lost the blocks in `dropped`."""
        for again in (True, False):
            try:
                self.pool.forget_used(self.chain.state())
                undone = self._requeue(dropped) + self.pool.payments() if dropped else []
                self.pool.recheck(
                    self.chain.state(),
                    self.chain.height + 1,
                    everything=bool(dropped)
                    or self.params.edition_at(self.chain.height + 1)
                    != self.params.edition_at(self.chain.height),
                )
                self._strand(undone)
                if dropped or self._undone_txs:
                    self._note_undone(dropped)
                break
            except StateDamaged:  # (they are made again the next time somebody asks)
                if not again:
                    raise
        self._try_disk(self._save_pool)
        if self.chain.shelf_error is not None:
            self._disk_trouble(self.chain.shelf_error)

    # ---- notaries --------------------------------------------------------

    def _load_statements(self) -> None:
        """What the notaries had said when this node stopped. (If it cannot
        be read, others have it, and the notaries go on.)

        What was final comes first, and by itself: the votes kept may be for
        a later block that is not here yet, and say nothing of that one."""
        if self.notaries is None:
            return
        try:
            kept = json.loads(files.read(self._notary_path, MOST_FILE))
            said, final = decode_all(kept["statements"]), kept["final"]
            final = final and (int(final[0]), bytes.fromhex(final[1]))
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError, KeyError, TypeError, IndexError) as error:
            self._lost = (
                f"what your notaries had said cannot be read back ({type(error).__name__}). Until "
                "they are heard again, work decides"
            )
            return
        if final and final[1] in self.chain.headers and self.chain.anchored:
            self.chain.settle(*final)
        wrong = self.notaries.take(said)[1]
        # (a bad one is damage, or of others: then one by one)
        if wrong and not isinstance(wrong, CannotCheck):
            for s in said:
                wrong = self.notaries.take([s])[1]
                if isinstance(wrong, CannotCheck):
                    break
        if isinstance(wrong, CannotCheck):
            raise RuntimeError(f"{wrong}. Nothing was changed; start again when that is mended")
        for one, other in zip(said, said[1:]):
            with contextlib.suppress(Invalid, sig.CannotCheck):
                self.notaries.expose(one, other)
        self._settle()

    def _keep_statements(self) -> None:
        if self._notary_path is None:
            return
        with self._notary_keeping:  # (or an older one could be written last)
            final = self.chain.signed
            self._try_disk(
                lambda: files.replace(
                    self._notary_path,
                    json.dumps(
                        {
                            "statements": [s.encode().hex() for s in self.notaries.all()],
                            "final": final
                            and [final[0], final[1].hex(), self.params.edition_at(final[0])],
                        }
                    ).encode(),
                )
            )

    def hear(self, statements: list, source: str = None) -> int:
        """Take what notaries said, from whoever has it, and pass on what is
        news. How many were."""
        if self.notaries is None:
            return 0
        news, wrong = self.notaries.take(
            statements,
            source is not None,
            lambda: (
                self._slow_lane(source) if source and self.refused(source) else self._verify_slots
            ),
        )
        if news:
            try:
                with self.lock:
                    dropped = self._settle()
                    if dropped:
                        self._tip_moved(dropped)
            finally:  # (what they said is right, whatever is wrong with this disk)
                self._keep_statements()
                self._tell_peers("/notary", {"statements": [s.encode().hex() for s in news]})
        if wrong:
            raise wrong
        return len(news)

    def _settle(self) -> list:
        """Go by what enough notaries signed, as far as we hold it. Returns
        the blocks this took off our chain. Under the lock."""
        chain, dropped = self.chain, []
        if self.notaries is None or self.split:
            return dropped
        for goal, final in ((self.notaries.agreed, False), (self.notaries.signed, True)):
            if (
                not goal
                or goal[1] not in chain.headers
                or goal == (chain.signed if final else chain.agreed)
                and chain.has(goal)
            ):
                continue
            try:
                if not chain.settle(*goal, final):
                    self._they_split(goal)
                    break
            # one of the blocks on that branch. A neighbour has it, and at the next block this is
            # tried again
            except Damaged as error:
                self._disk_trouble(error)
                break
            self._settled_new |= final
            dropped += chain.dropped
        return dropped

    def _lacking_signed(self):
        """The newest block that enough notaries agreed on, or that is final,
        if it is not in our chain. Or None."""
        if self.notaries is None or self.split:
            return None
        return next(
            (
                goal
                for goal in (self.notaries.agreed, self.notaries.signed)
                if goal and not self.chain.has(goal)
            ),
            None,
        )

    def _they_split(self, goal: tuple) -> None:
        self.split = (
            f"your notaries signed block {goal[0]} ({goal[1].hex()[:16]}) of a history that leaves "
            "the one which they settled before. Honest ones never do that. This node stays with "
            "the first, and goes by them no more. Ask them what happened. (To begin with them "
            "anew: stop the node, delete notary.dat in its folder)"
        )
        self._settled_new = True

    def _wanted(self):
        """The way to a block that we must have and have not: the one named
        with --anchor, or else the newest that enough notaries signed."""
        with self.lock:
            goal = None
            if not self.chain.anchored:
                goal = self.params.anchor
            else:
                goal = self._lacking_signed()
            way = self._way
            if goal is None or way and way.goal[1] in self.chain.headers:
                way = None
            if goal and goal[1] not in self.chain.headers and (way is None or way.goal != goal):
                # (they sign faster than a long way is read: what is known of it counts)
                way = Way(goal, way)
            self._way = way
            self._wanted_since = None if way is None else self._wanted_since or time.monotonic()
            return way

    def _hear_from(self, peer: str, status: dict) -> None:
        """Bring a neighbour and this node to the same of what the notaries
        said, both ways: it may have nobody else to hear it from, and we may
        be the one who names it while it does not know of us."""
        if self.notaries is None or status.get("circle") != self._circle():
            return
        theirs = status.get("heard"), status.get("words")
        ours = self._digest(), self._words()
        if theirs == ours:
            return
        at, then = self._heard_all.get(peer, (0.0, None))
        if then == (theirs, ours) and time.monotonic() - at < 60:
            return  # (one of us has something that the other does not take)
        self._heard_all[peer] = time.monotonic(), (theirs, ours)
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError, Invalid):
            if theirs[1] != ours[1]:
                self._speak_with(peer)
            if theirs[0] != ours[0]:
                said = decode_all(http_json("GET", peer + "/notary")[1]["statements"])
                self.hear(said, source=peer)
                known = {s.key for s in said}
                lacks = [s.encode().hex() for s in self.notaries.brief() if s.key not in known]
                if lacks:
                    http_json("POST", peer + "/notary", {"statements": lacks})

    def _speak_with(self, peer: str) -> None:
        reply = http_json(
            "POST", peer + "/words", {"words": [], "have": [w.id for w in self.roll.all()]}
        )[1]
        self.hear_words(decode_all(reply["words"], MOST_WORDS, Word), peer)
        lacks = set(reply["lacks"])
        if lacks:
            http_json(
                "POST",
                peer + "/words",
                {
                    "words": [
                        w.encode().hex()
                        for w in self.roll.but({w.id for w in self.roll.all()} - lacks)
                    ],
                    "have": None,
                },
            )

    def hear_words(self, words: list, source: str = None) -> int:
        """Questions and answers of notaries (see `notary.Word`). Passed on
        as votes are."""
        if self.roll is None:
            return 0
        news, wrong = self.roll.take(
            words,
            lambda: (
                self._slow_lane(source) if source and self.refused(source) else self._verify_slots
            ),
        )
        if news:
            self._tell_peers("/words", {"words": [w.encode().hex() for w in news], "have": None})
        if wrong:
            raise wrong
        return len(news)

    def _circle(self) -> str:
        return self.notaries.circle.hex()[:16] if self.notaries else ""

    def _words(self) -> str:
        return (
            H(b"words", "".join(sorted(w.id for w in self.roll.all())).encode()).hex()[:16]
            if self.roll
            else ""
        )

    def _astray(self) -> bool:
        """Whether this chain lacks what the notaries signed. (That is some
        blocks deep when they do. So it is another chain, or far behind.)"""
        return self._lacking_signed() is not None

    def _digest(self) -> str:
        return self.notaries.digest().hex()[:16] if self.notaries else ""

    def _try_disk(self, write) -> None:
        """Write something that is good to have but not worth stopping for."""
        try:
            write()
            self._disk_fine()
        except OSError as error:
            self._disk_trouble(error)

    def _good(self, tx: Tx) -> bool:
        """verify_tx, with the operator told when this machine cannot say."""
        try:
            good = verify_tx(tx)
        except CannotCheck as error:
            self.last_check_error = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {error}"
            raise
        self.last_check_error = None
        return good

    def _remember_bad(self, block_hash: bytes, why: str) -> None:
        """A block that broke a rule is refused unread for a while, so the
        same block cannot buy the same checks again."""
        with self.lock:
            self._bad_blocks[block_hash] = time.monotonic(), why
            while len(self._bad_blocks) > 1000:
                self._bad_blocks.popitem(last=False)

    # ---- keeping pending payments ---------------------------------------
    #
    # A payment a node has accepted must not vanish because that node was
    # stopped before a block took it. So each is written to disk as it is
    # accepted, and pending payments are offered to peers again every so
    # often: a peer that was down, or restarted without them, learns them.

    def _load_pool(self) -> None:
        """Read the saved pool back through every check, signatures
        included. The file is no more trusted than a stranger's request."""
        try:
            data = files.read(self._pool_path, POOL_FILE_MAX + MAX_BLOCK_BYTES)
        except OSError:
            data = b""
        state, height = self.chain.state(), self.chain.height + 1
        for raw in self._pool_records(data):
            try:
                tx = Tx.decode(raw)
                self.pool.judge(tx, state, height, known=True)
                if verify_tx(tx):
                    self.pool.add(tx, state, height, known=True)
                    self._recent.add(tx)
            except CannotCheck as error:
                raise RuntimeError(
                    f"{error}. Nothing was changed; start again when that is mended"
                ) from None
            except (DecodeError, Invalid, ValueError):
                continue
        self._try_disk(self._save_pool)  # a full disk is no reason not to start

    @staticmethod
    def _pool_records(data: bytes):
        """The payments in the pool's file. Each begins with the file's own
        marker, so that one damaged length does not lose all that follow.
        (Unguessable, for a payment is written by a stranger.)"""
        # The marker stands at the start of the file and again right after, at
        # the first record: damage to one of the two leaves the other.
        at = len(POOL_TAG)
        first, second = data[at : at + 16], data[at + 16 : at + 32]
        if data.startswith(POOL_TAG) or (first == second and len(first) == 16):
            # With one of them damaged, the payments that each one finds. (A
            # damaged second one finds itself, and so the first payment.)
            found = {}
            for marker in {first, second}:
                found.update(Node._records_after(data, marker, at + 16))
            return [found[position] for position in sorted(found)]
        return [raw for _, raw in Node._records_after(data, b"", 0)]  # as written before stage 11

    @staticmethod
    def _records_after(data: bytes, marker: bytes, position: int):
        """(where, bytes) of each record that begins with `marker`."""
        while position + len(marker) + 4 <= len(data):
            if marker:
                position = data.find(marker, position)
                if position < 0:
                    return
            begin = position + len(marker) + 4
            size = int.from_bytes(data[begin - 4 : begin], "big")
            following = data.find(marker, begin) if marker else -1
            whole = begin + size <= len(data) and (following < 0 or following >= begin + size)
            if whole and size:
                yield begin, data[begin : begin + size]
            elif not marker:
                return
            position = begin + size if whole else begin

    def _save_pool(self) -> None:
        """Write the whole pool afresh. Done after each block, so the notes
        of what was accepted since the last one never pile up."""
        if not self._pool_path or self._pool_saved == self.pool.version:
            return
        if self._store:
            # else a power cut could leave a payment neither here nor in a block
            self._store.settle()
        version = self.pool.version
        marker = os.urandom(16)
        files.replace(
            self._pool_path,
            POOL_TAG
            + marker
            + b"".join(
                marker + struct.pack(">I", len(raw)) + raw
                for raw in (t.encode() for t in self.pool.payments())
            ),
        )
        if self._pool_fd is not None:
            os.close(self._pool_fd)
            self._pool_fd = None
        self._pool_fd = files.open_ordinary(self._pool_path, os.O_WRONLY | os.O_APPEND)
        self._pool_saved, self._pool_marker = version, marker

    def _note_payment(self, tx: Tx) -> None:
        """Add one accepted payment to the file at once, so that not even
        being killed the next moment loses it."""
        if self._pool_fd is not None:
            raw = tx.encode()
            self._try_disk(
                lambda: os.write(
                    self._pool_fd, self._pool_marker + struct.pack(">I", len(raw)) + raw
                )
            )
            if os.fstat(self._pool_fd).st_size > POOL_FILE_MAX:
                self._try_disk(self._save_pool)  # only so much of it is read back

    def _offer_again(self) -> None:
        """Offer some pending payments to peers again: a few, whole queues
        in number order, those waiting longest first. A peer still working
        through what it was given before is left alone."""
        with self.lock:
            payloads = [{"tx": tx.encode().hex()} for tx in self.pool.oldest_queues(RESEND_MAX)]
        for peer in self.targets() if payloads else ():
            box = self._outbox(peer)
            if box.waiting() == 0:
                for payload in payloads:
                    box.put("/tx", payload)

    def _pool_loop(self) -> None:
        jitter = random.Random()
        while self._running:
            # Not on a fixed beat: nodes started together must not all
            # offer again in the same instant.
            pause = time.monotonic() + POOL_RESEND_SECONDS * jitter.uniform(0.5, 1.5)
            while self._running and time.monotonic() < pause:
                time.sleep(min(0.5, POOL_RESEND_SECONDS / 4))
            try:
                self._offer_again()
            except Exception:
                pass  # nothing may end this loop

    def _strand(self, undone: list) -> None:
        """What a fork made impossible may only be impossible for now: it
        rests on something of somebody else that was undone with it (the
        opening of a pool, the token itself, the coin it spends) and will be
        mined again in a moment. Forgotten here, a whole crowd's payments
        were gone for one undone block. So they are kept beside the pool,
        and tried again after each block."""
        state, height = self.chain.state(), self.chain.height + 1
        fresh = {}
        for tx in undone:  # (of two with one number, the first: it was mined)
            fresh.setdefault((tx.sender, tx.nonce), (tx, height + STRANDED_BLOCKS))
        self._stranded.update(fresh)
        room = STRANDED_BYTES
        # The last fork's first, or what an earlier one left could keep the
        # room from it; and each sender's in order.
        for key in sorted(self._stranded, key=lambda key: -self._stranded[key][1]):
            tx, until = self._stranded[key]
            if key not in self.pool.items and height <= until and room > 0:
                with contextlib.suppress(Invalid):
                    self.pool.add(tx, state, height, known=True)
                if key not in self.pool.items and tx.nonce >= state.get(tx.sender, (0, 0))[1]:
                    room -= len(tx.sig)
                    continue
            del self._stranded[key]

    def _requeue(self, dropped: list) -> list:
        """After a fork switch, put payments from the losing blocks back in
        the pending pool, so they are mined again if still valid. Their
        signatures were checked when those blocks were. Returns those that
        there is no place for now, as many as are kept beside the pool."""
        state, height = self.chain.state(), self.chain.height + 1
        # What still waits from the same senders comes after what was undone.
        # Left in the pool meanwhile there would be a gap before it, and a
        # full pool reckons what each queue pays from its first to its last.
        # (That raised, half-way: the block was not passed on, and until the
        # next one no payment was taken.) One sender gets back the first
        # WINDOW. One block at a time: all of them together would be a day's.
        aside, senders, left, room = [], set(), [], STRANDED_BYTES
        for block_hash in dropped:
            try:
                block = self.chain.blocks[block_hash]
            except (OSError, DecodeError) as error:  # damaged on disk: the rest must still go on
                self._disk_trouble(error)
                continue
            kept = iter(self.witnesses.get(block_hash, ()))
            for tx in block.txs:
                if not tx.sig:
                    signature = next(kept, None)
                    if signature is None:
                        continue  # its signature was not kept
                    tx = replace(tx, sig=signature)
                if tx.sender not in senders:
                    senders.add(tx.sender)
                    aside += self.pool.take({tx.sender})
                try:
                    self.pool.add(tx, state, height, known=True)
                except Invalid:
                    if tx.nonce >= state.get(tx.sender, (0, 0))[1] and room > 0:
                        room -= len(tx.sig)
                        left.append(tx)
        for tx in aside:
            try:
                self.pool.add(tx, state, height, known=True)
            except Invalid:
                left.append(tx)
        return left

    # ---- telling peers -----------------------------------------------------

    def _outbox(self, peer: str) -> Courier:
        with self.lock:
            box = self._out.get(peer)
            if box is None:
                if len(self._out) > 4 * net.MAX_CONNECTIONS:  # peers come and go with discovery
                    for url in [u for u, b in self._out.items() if b.waiting() == 0]:
                        del self._out[url]
                box = self._out[peer] = Courier(peer, lambda: self._apart_from(peer))
            return box

    def _tell_peers(self, path: str, payload: dict) -> None:
        for peer in self.targets():
            self._outbox(peer).put(path, payload)

    # ---- sync ----------------------------------------------------------

    def targets(self, choose: bool = False) -> list:
        """The peers to talk to now. With discovery on, the set is chosen
        afresh only by the discovery loop (`choose`), once a round; every
        other caller (a broadcast, a status request) gets that round's set.
        Choosing is not free, and nobody outside should be able to trigger it."""
        if not self.discover:
            return list(self.peers)
        with self.lock:
            if choose or self._chosen is None or self._chosen[0] != self.peers:
                self.book.anchors = list(dict.fromkeys(self.peers))
                self._chosen = (
                    list(self.peers),
                    [p for p in self.book.outbound() if p != self.advertise],
                )
            return list(self._chosen[1])

    def sync_once(self) -> None:
        """Ask each peer for its best chain and adopt it if it is valid and has more work."""
        for peer in self.targets(choose=True):
            self._visit(peer)

    def _sync_round(self, peer: str):
        """`_sync_from`, but not at once again with a peer that showed much
        and gave nothing, however it ended: reading a whole chain that turns
        out to be less than was claimed costs us time and the peer nothing.
        Returns False if this peer was no use, None if it is being left
        alone, else True."""
        until, pause = self._rests.get(peer, (0.0, SYNC_INTERVAL))
        with self.lock:
            if time.monotonic() < until or peer in self._visited:
                return None
            self._visited.add(peer)
        try:
            return self._visit_once(peer, pause)
        finally:
            self._visited.discard(peer)
            if self._store:
                with self.lock:
                    # (else nothing is written, and that says nothing of the disk)
                    if self._store.unsettled:
                        self._try_disk(self._store.settle)

    def _visit_once(self, peer: str, pause: float) -> bool:
        tally, useful, worked = {"headers": 0, "blocks": 0, "strange": False}, False, effort.spent()
        try:
            self._mend(peer)
            before = self._beyond.get(peer)
            found = self._sync_from(peer, tally)
            useful = found not in (False, "short")
            if peer in self.peers:
                (self._others.add if found is False else self._others.discard)(peer)
            if found is not False:  # (that would be another network's)
                self._heard, self._heard_at = True, stopwatch()
            if self._beyond.get(peer) is before and not tally.get("cut"):
                self._beyond.pop(peer, None)  # it shows nothing of the kind any more
        except Damaged as error:
            self._disk_trouble(error)  # ours, not the peer's
            return True
        except _Ours as error:  # a full disk, or no OpenSSL to check with
            if isinstance(error.args[0], OSError):
                self._disk_trouble(error.args[0])
            else:
                self.last_check_error = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {error.args[0]}"
            return True
        except _Gone:
            self._gone_at = time.monotonic()
            self._gone_since = self._gone_since or self._gone_at
        except Exception as error:  # whatever a peer sends, the next peer still gets its turn
            tally["broke"] = tally.get("broke") or isinstance(error, OSError)
        worked = effort.spent() - worked
        much = tally["headers"] > SYNC_FREE_HEADERS or tally["strange"] or worked > SYNC_FREE_WORK
        if (much or worked) and not tally["blocks"]:
            # Work that needs memory costs us every time what it cost the peer once, if ever. So it
            # is asked again only when ten times as long has passed, however little it was (many
            # small ones add up), and however its chain ended. A line that breaks (or a chain that
            # changes meanwhile) is forgiven once: each time, and to hang up would be the way around
            # this.
            rest = (
                min(SYNC_REST_MAX, 10 * worked)
                if not tally.get("broke") or peer in self._broke
                else 0
            )
            if much:
                useful, pause = False, min(SYNC_PAUSE_MAX, 2 * pause)
                rest = max(rest, pause)
            if tally.get("broke"):
                if len(self._broke) > 1000:
                    self._broke.clear()
                self._broke.add(peer)
            if len(self._rests) > 1000:
                self._rests.clear()
            self._rests[peer] = time.monotonic() + rest, min(
                max(pause, rest) if much else pause, SYNC_PAUSE_MAX
            )
        elif tally["blocks"]:
            self._rests.pop(peer, None)
            self._broke.discard(peer)
        return useful

    def _mend(self, peer: str) -> None:
        """Have this peer's copy of any stored block that was found damaged.
        (Without it, a node that needed one of them could not follow a
        heavier chain until somebody restarted it.)"""
        now, mended = time.monotonic(), []
        with self.lock:
            wanted = [h for h in self._damaged if self._lacks.get((peer, h), now) <= now]
        # Not the same hundred each time: they may be ones that nobody has.
        for block_hash in random.sample(wanted, min(100, len(wanted))):
            try:
                status, reply = http_json("GET", peer + "/block/raw/" + block_hash.hex())
                if status == 404:
                    if len(self._lacks) > 10_000:
                        self._lacks.clear()
                    self._lacks[(peer, block_hash)] = now + LACKS_SECONDS
                    continue
                raw = bytes.fromhex(reply["block"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
            try:
                with self.lock:
                    if self._stopped:
                        return
                    self._store.mend(block_hash, raw)
                    self._damaged.discard(block_hash)
                mended.append(block_hash)
            except OSError:
                pass  # not a true copy, or the disk does not take it
        if mended:
            with self.lock:
                if not self._stopped:
                    # What damaged them may have reached the ones beside them.
                    self._damaged.update(
                        h for h in self._store.beside(mended) if not self._store.sound(h)
                    )
                    self._disk_fine()
                    # (one of them may have kept us from the branch that notaries agreed on)
                    dropped = self._settle()
                    if dropped:
                        self._tip_moved(dropped)

    def _visit(self, peer: str) -> None:
        """One round with one peer: sync, and if discovery is on, record how
        it went, ask whom it knows, and tell it where we are."""
        on_our_network = self._sync_round(peer)
        if not self.discover or on_our_network is None:
            return
        with self.lock:
            (self.book.mark_good if on_our_network else self.book.mark_bad)(peer)
        if not on_our_network:
            return
        try:
            _, reply = http_json("GET", peer + "/peers", most=SMALL)
            listed = reply["peers"]
            if isinstance(listed, list):
                with self.lock:
                    for url in listed[:MAX_SHARED]:
                        if url != self.advertise:
                            self.book.add(url, peer)  # refuses anything malformed
            # Announce again now and then: a peer that lost us from its
            # table (it was unreachable for a while) must be able to relearn us.
            if (
                self.advertise
                and time.monotonic() - self._announced.get(peer, -1e9) > ANNOUNCE_SECONDS
            ):
                http_json("POST", peer + "/hello", {"url": self.advertise})
                if len(self._announced) > 1000:
                    self._announced.clear()
                self._announced[peer] = time.monotonic()
        except Exception:
            pass

    def _discover_loop(self) -> None:
        """With discovery on, the set of peers changes, so each round starts
        a short-lived visit per peer. A peer still busy from the last round
        is left alone; a stalled one delays nobody else."""
        while self._running:
            strays = self._strays
            try:
                for peer in self.targets(choose=True):
                    thread = self._peer_threads.get(peer)
                    if thread is None or not thread.is_alive():
                        thread = threading.Thread(target=self._visit, args=(peer,), daemon=True)
                        self._peer_threads[peer] = thread
                        thread.start()
                for peer in [p for p, t in self._peer_threads.items() if not t.is_alive()]:
                    del self._peer_threads[peer]
            except Exception:  # nothing may end this loop: syncing depends on it
                pass
            self._until_next_round(strays)

    def _peer_headers(self, peer: str, start: int) -> list:
        status, reply = http_json("GET", f"{peer}/headers/from/{start}", most=MAX_HEADER_REPLY)
        if status != 200:
            raise OSError("no answer")  # busy, or its disk fails: that is not a fault
        raw = reply["headers"]
        if not isinstance(raw, list) or len(raw) > MAX_HEADERS_PER_REPLY:
            raise ValueError("malformed header reply")
        return [decode_header(bytes.fromhex(h)) for h in raw]

    def _persist(self, ask):
        """Ask a peer a few times: on a poor line, one lost answer in
        hundreds threw the whole of a long round away."""
        for wait in (*SYNC_RETRIES, None):
            try:
                return ask()
            except (OSError, ValueError, KeyError, TypeError):
                if wait is None or self._stopped:
                    raise
                time.sleep(wait)

    def _sync_from(self, peer: str, tally: dict = None):
        """Headers first, bodies only for a chain that has earned them.

        Security: a peer's claims cost it nothing, so nothing large is
        downloaded on a claim. Headers are small; each must carry valid
        proof-of-work at the difficulty our own rules require, and together
        they must outweigh our chain, before one block body is fetched.
        Bodies are then validated and stored one at a time.

        However long the branch: its headers are followed until they do
        outweigh our chain, with only the last few kept (what the difficulty
        rule looks back at) and the first SYNC_MAX_BLOCKS, whose bodies come
        next. (With a limit on headers, two halves of a network apart for
        longer than that would never have joined again.)

        Returns False if the peer is not of our network, "short" if what it
        showed was less than it claimed. Counts in `tally` the headers read
        and the blocks stored.
        """
        tally = {"headers": 0, "blocks": 0, "strange": False} if tally is None else tally
        _, status = http_json("GET", peer + "/status", most=SMALL)
        if status["chain_id"] != self.params.chain_id.hex():
            began = self.params.ids_by_rules().get(bytes.fromhex(str(status["chain_id"])[:64]))
            if began is not None and peer in self.peers:
                self._began[peer] = began  # (a name of ours, so there are few)
            return False  # not our network: not a peer of ours at all
        # Before we have the block named with --anchor only a chain that has it
        # is of use, and that one whatever its work. Nothing of another is
        # fetched: it would fill the disk, and never be the one to go by.
        # The same goes for a block that enough notaries signed.
        self._hear_from(peer, status)
        way, settled = self._wanted(), self.chain.firm
        if way is None and int(status["work"]) <= self.chain.total_work:
            return
        if way and (int(status["height"]) < way.top or not self._learn(way, peer)):
            return
        found = self._find_join(peer, way, tally)
        if not found:
            return found
        order = self._earned(peer, tally, way, settled, *found)
        if not isinstance(order, list):
            return order
        self._take_blocks(peer, tally, order)

    def _find_join(self, peer: str, way, tally: dict):
        """Where the peer's best chain joins blocks we hold: (height, the headers from there on).
        None if that is of no use, False if it shows nothing that joins."""
        # Further back each time, in case we are on a losing fork.
        # A heavier chain can be shorter than ours, so an empty reply at our
        # own height is also a reason to look further back.
        start, step = way.begin(self.chain.headers) if way else self.chain.height + 1, 1
        while True:
            try:
                batch = self._persist(lambda: self._peer_headers(peer, start))
            except (ValueError, KeyError, TypeError):
                tally["strange"] = True  # an answer, but not one that any node of ours gives
                raise
            if batch and batch[0].prev in self.chain.blocks:
                with self.lock:
                    fork, aside = self.chain._path_from_main(batch[0].prev)
                    if way is None and aside and fork < self.chain.firm:
                        # It leaves ours below what is settled, and we hold some of it already.
                        # (Not so if they join ours itself further down: we may have stepped back
                        # too far.)
                        return None
                return start, batch
            tally["headers"] += len(batch)  # a real one joins soon, and then blocks come
            if start == 1:
                # It claims more work than ours, and shows nothing that joins
                # even our first block.
                tally["strange"] = True
                return False
            start, step = max(1, start - step), step * 2

    def _earned(self, peer: str, tally: dict, way, settled: int, start: int, batch: list):
        """Follow the peer's headers until they outweigh our chain (or reach what we must have).
        Returns those whose blocks come next, "short" if they never do, or None to leave it."""
        recent, order = OrderedDict(), []

        def lookup(block_hash):
            return recent.get(block_hash) or self.chain._header(block_hash)

        def elsewhere(header) -> bool:
            """Whether this is no way to what we must have, or leaves what is settled."""
            if way:
                return (
                    header.height <= way.top
                    and header.hash not in self.chain.headers
                    and not way.has(header)
                )
            return header.height <= settled and self.chain.main[header.height] != header.hash

        def enough() -> bool:
            # (`order` is on the way, or beyond)
            return bool(order) if way else work > self.chain.total_work

        # Every header must follow the one before it, so nobody can lead us
        # round in circles, and its time must be later, so none can go on
        # for ever. Those we hold already (our search may land well below the
        # fork) come first and cost nothing.
        begun, early = time.monotonic(), False
        last, work = batch[0].prev, self.chain.work[batch[0].prev]
        keep = self.params.retarget_window + 1
        while batch and not early and (not enough() or len(order) < SYNC_MAX_BLOCKS):
            spent, now = time.monotonic(), int(self.chain._clock())
            tally["headers"] += len(batch)
            if any(map(elsewhere, batch)):
                return None  # nothing of it is fetched, nor heeded
            try:
                effort.ahead(
                    [h for h in in_a_row(batch, last) if h.hash not in self.chain.headers],
                    self.params.memory_mb,
                    sound_but_for_work(self.params, lookup),
                )
            except CannotCheck as error:
                raise _Ours(error) from None
            for header in batch:
                if header.prev != last:
                    # Between two answers its chain may have changed. One answer is one chain.
                    if header is batch[0]:
                        tally["broke"] = True
                    else:
                        tally["strange"] = True
                    return None
                last = header.hash
                if not order and last in self.chain.blocks:
                    work = self.chain.work[last]
                    continue
                try:
                    check_header(self.params, header, lookup, now)  # raises on any fault
                except Invalid as error:
                    if not isinstance(error, (TooEarly, Newer)):
                        # (Where work needs memory, junk is not looked at again two seconds later.)
                        tally["strange"] = tally["strange"] or bool(self.params.memory_mb)
                        raise
                    early = True
                    self._note_beyond(peer, tally, header, batch, lookup, work)
                    break
                work += work_of(header.target)
                self._heard_at = stopwatch()  # (a first sync takes long, and it is no silence)
                recent[last] = header
                while len(recent) > keep:
                    recent.popitem(last=False)
                if len(order) < SYNC_MAX_BLOCKS:
                    order.append(header)
            if self._stopped or time.monotonic() - begun > SYNC_WALK_SECONDS:
                return None
            if len(order) == SYNC_MAX_BLOCKS:  # a long one: leave time for everything else
                time.sleep(time.monotonic() - spent)
            start += len(batch)
            if early:
                break
            try:
                batch = self._persist(lambda: self._peer_headers(peer, start))
            except (OSError, ValueError, KeyError, TypeError) as error:
                batch = []  # what it showed so far may be enough
                tally["broke"] = isinstance(error, OSError)
        if not enough():
            if early:
                return None  # the rest of what it claims may yet come
            return "short"  # real work, but not more than ours: nothing to gain
        return order

    def _note_beyond(self, peer, tally: dict, header, batch: list, lookup, work: int) -> None:
        """The peer's chain goes on from `header` with blocks that our clock, or this software, does
        not allow. Remember how far.

        That is not a fault, only not yet. (Taken for one, it threw away the whole chain before it:
        two miners whose blocks came quickly, dated up to the limit, never joined at all.)"""
        read = []

        def on_from(height):
            try:
                read.append(self._persist(lambda: self._peer_headers(peer, height)))
            except (OSError, ValueError, KeyError, TypeError):
                tally["cut"] = True  # no word of its having less than before
                raise
            return read[-1]

        unseen, more, newer = count_unseen(
            self.params,
            [h for h in batch if h.height >= header.height],
            len(batch),
            lookup,
            on_from,
            to_outweigh(self.chain.total_work, self.chain.headers[self.chain.tip]) - work,
        )
        if newer:
            # Not at once again; and cheap ones count as read, whatever they weigh.
            tally["headers"] += min(unseen, SYNC_FREE_HEADERS + 1) + sum(map(len, read))
        if tally.get("cut") and peer in self._beyond and self._beyond[peer][0] >= work + more:
            return
        if work + more > self.chain.total_work:
            # With a slow clock we follow, but always this far
            # behind. Whoever goes by us must be able to know.
            self._beyond[peer] = (work + more, header.height - 1 + unseen, stopwatch(), newer)
            while len(self._beyond) > MAX_BEYOND:  # (what is nearest to being outgrown)
                self._beyond.pop(min(list(self._beyond), key=lambda p: self._beyond[p][0]), None)

    def _take_blocks(self, peer: str, tally: dict, order: list) -> None:
        """Fetch the blocks of these headers one by one, and check and store each."""
        in_parts = len(order) <= FEW and not self.params.aggregation
        ahead = (
            None
            if len(order) <= FEW
            else Ahead(
                lambda method, path, message: http_json(method, peer + path, message),
                [h.hash for h in order],
            )
        )
        for header in order:
            if header.hash in self.chain.headers:  # it came another way
                continue
            # Near the tip a neighbour may be about to push it. Further back
            # there is no waiting for another round to bring it: the slowest
            # neighbour would set the pace of a first sync.
            if len(order) <= FEW and self._is_coming(header.hash):
                continue
            block, in_parts = self._fetch_block(
                peer, header, ahead and ahead.get(header.hash), in_parts
            )
            if block.header != header:
                return  # not the block whose header we checked
            try:
                self.submit_block(
                    block, relay=False, source=peer, earned=True, loose=len(order) > FEW
                )
            except (OSError, CannotCheck) as error:
                raise _Ours(error) from None  # (what peers do wrong is never one of these)
            tally["blocks"] += 1
            self._heard_at = stopwatch()

    def _fetch_block(self, peer: str, header, raw, in_parts: bool) -> tuple:
        """(the block, whether to ask for the next in parts). `raw`: it was fetched ahead."""
        block = None

        def whole():
            return self._whole_block(peer, header.hash)

        ask_parts = in_parts
        if raw:
            block = Block.decode(raw, self.params.max_txs, self.params.aggregation)
        elif not in_parts and not self.params.aggregation:
            begun = time.monotonic()
            try:
                block = whole()
            except (OSError, ValueError, KeyError, TypeError):
                # The line broke, or a block is more than it can carry at
                # once. In parts it comes either way.
                ask_parts, in_parts = True, time.monotonic() - begun > net.HTTP_DEADLINE / 2
        if ask_parts and block is None:
            txs = self._persist(
                lambda: fetch(
                    lambda method, path, message: http_json(method, peer + path, message),
                    header,
                    self._recent,
                    Tx.decode,
                    self.params.max_txs,
                )
            )
            block = None if txs is None else Block(header, txs)
        if block is None:
            block = self._persist(whole)
        return block, in_parts

    def _learn(self, way: Way, peer: str) -> bool:
        """Learn from this peer how the block named with --anchor is reached
        from those we hold. False if its chain is another one, or this has to
        go on another time: what is learnt stays learnt."""
        begun = time.monotonic()
        while way.next not in self.chain.headers:
            low = way.low
            if low == 1 or self._stopped or time.monotonic() - begun > SYNC_WALK_SECONDS:
                return False
            way.add(
                self._persist(lambda: self._peer_headers(peer, max(1, low - MAX_HEADERS_PER_REPLY)))
            )
            if way.low == low:
                return False  # (whatever it was that it showed instead)
            self._heard_at = stopwatch()
        with self.lock:
            if way.goal not in (
                self.params.anchor,
                *((self.notaries.agreed, self.notaries.signed) if self.notaries else ()),
            ):
                return False  # others brought it while this one took its time, or it is of the past
            first = way.begin(self.chain.headers)
            before = way.next if first == way.low else way.at(first - 1)
            if (
                way.goal != self.params.anchor
                and before in self.chain.headers
                and self.chain._path_from_main(before)[0] < self.chain.settled
            ):
                self._they_split(way.goal)
                return False
        return True

    def _whole_block(self, peer: str, block_hash: bytes) -> Block:
        status, reply = http_json("GET", peer + "/block/raw/" + block_hash.hex())
        if status == 404:
            raise _Gone
        return Block.decode(
            bytes.fromhex(reply["block"]), self.params.max_txs, self.params.aggregation
        )

    def _sync_loop(self, peer: str) -> None:
        """One loop per peer, so a peer that stalls delays only itself, and
        nothing a peer sends can end the loop."""
        while self._running:
            strays = self._strays
            self._sync_round(peer)
            self._until_next_round(strays)

    def _apart_from(self, peer: str) -> None:
        """This peer could not place a block of ours. It may not know of us,
        and then only we can join the two chains, in one of the moments when
        its own is ahead. So look often, for as long as a round."""
        with self.lock:
            if not self._running or peer in self._chased or len(self._chased) >= MAX_CHASED:
                return
            self._chased.add(peer)

        def chase():
            end = time.monotonic() + SYNC_INTERVAL
            try:
                while self._running and time.monotonic() < end:
                    self._sync_round(peer)
                    time.sleep(SYNC_INTERVAL / 10)
            finally:
                self._chased.discard(peer)

        threading.Thread(target=chase, daemon=True).start()

    def _note_undone(self, dropped: list) -> None:
        """Another chain took the place of the blocks in `dropped`, or a
        block came after that. A race of a block or two is ordinary. What is
        not: many at once, or a payment in them that can never come back,
        because its sender used the number for another one. That is what
        paying twice looks like to whoever was paid first. The other payment
        may come later than the switch, so they are watched until then."""
        chain, headers = self.chain, self.chain.headers
        first = headers[dropped[0]].height if dropped else chain.height
        # the deepest first: if they are too many, those count
        for at, block_hash in enumerate(dropped):
            deep = len(dropped) - at
            with contextlib.suppress(OSError, DecodeError):  # (damaged on disk, and reported)
                for tx in chain.blocks[block_hash].txs if deep > 1 else ():
                    if len(self._undone_txs) < UNDONE_WATCHED:
                        self._undone_txs.setdefault(
                            tx.txid,
                            (tx.sender, tx.nonce, tx.expires, deep, first, time.monotonic()),
                        )
        state, now = chain.state(), time.monotonic()
        for txid in [t for t, seen in self._undone_txs.items() if now - seen[-1] > UNDONE_SECONDS]:
            del self._undone_txs[txid]
        used = {
            txid: deep
            for txid, (sender, nonce, expires, deep, _, _) in self._undone_txs.items()
            if nonce < state.get(sender, (0, 0))[1] or 0 < expires < chain.height
        }
        last, again = self._undone_now(), set()
        for block_hash in chain.main[first:] if used or last else ():
            with contextlib.suppress(OSError, DecodeError):
                again.update(tx.txid for tx in chain.blocks[block_hash].txs)
        for txid in used:
            del self._undone_txs[txid]
        gone = {txid: deep for txid, deep in used.items() if txid not in again}
        old = (
            {txid: deep for txid, deep in last["gone"].items() if txid not in again} if last else {}
        )
        # the first chain won again, and they are mined after all
        if last and len(old) < len(last["gone"]):
            self.undone = last | {"gone": old} if old or last["blocks"] >= UNDONE_BLOCKS else None
        if len(dropped) >= UNDONE_BLOCKS or gone:
            # What came before stays named: a small one must not hide it.
            self.undone = {
                "at": now,
                "when": time.strftime("%Y-%m-%d %H:%M:%S"),
                "gone": dict(
                    heapq.nlargest(
                        UNDONE_WATCHED, {**gone, **old}.items(), key=lambda item: item[1]
                    )
                ),
                "blocks": max(len(dropped), last["blocks"] if last else 0),
            }

    def _undone_now(self):
        """What there is to tell about changed history, or None."""
        last = self.undone
        return last if last and time.monotonic() - last["at"] < UNDONE_SECONDS else None

    def _undone_worst(self, most: int) -> list:
        """(txid, how deep), the deepest first. (There may be thousands, and
        anybody may ask.)"""
        gone = (self._undone_now() or {"gone": {}})["gone"]
        return heapq.nlargest(most, gone.items(), key=lambda item: item[1])

    def _undone_text(self):
        """In words. A payment can also be lost without another in its place:
        if the coin it spent came from a payment that was replaced."""
        last, height = self._undone_now(), self.chain.height
        late = [
            txid.hex()
            for txid, (*_, since, _) in list(self._undone_txs.items())
            if height >= since + UNDONE_LATE
        ]
        if not last and not late:
            return None
        last = last or {"when": "", "gone": {}, "blocks": 0}
        gone = last["gone"]
        names = self._undone_worst(5)
        said = f"{last['when']} ".lstrip()
        if late:
            said += (
                f"{len(late)} payments that were mined were undone and have not been mined again "
                "so far: " + ", ".join(late[:5]) + (", ..." if len(late) > 5 else "") + ". "
            )
        if last["blocks"] >= UNDONE_BLOCKS:
            said += f"another chain took the place of the last {last['blocks']} blocks. "
        if names:
            said += (
                f"{len(gone)} payments that were mined, up to {names[0][1]} blocks deep, were "
                "undone and can never be mined again: their senders used the same number for "
                "another payment, or their last block has passed. Whoever they were to was not "
                "paid, unless that other payment went to them as well: "
                + ", ".join(t.hex() for t, _ in names)
                + (
                    ", ... (whether yours is among them: ask this node for /undone/ID)"
                    if len(gone) > 5
                    else ""
                )
                + ". "
            )
        return said + "Wait for more confirmations before you rely on a payment"

    def troubles(self) -> dict:
        """What the operator should know of, by kind; None where all is well."""
        newer = self.newer()
        gone, now = self._gone_since, time.monotonic()
        return {
            "history_error": self._undone_text(),
            "peer_error": self._peer_text(),
            "anchor_error": self._anchor_text(),
            "notary_error": self._notary_text(),
            "disk_error": self.last_disk_error,
            "check_error": self.last_check_error,
            "forget_error": self.last_forget_error,
            "mining_error": self.last_mining_error,
            "outdated": OUTDATED.format(newer) if newer else None,
            # (While another neighbour is sending them, all is well.)
            "old_blocks_error": (
                OLD_GONE
                if gone and now - gone > GONE_PATIENCE and now - self._gone_at < SYNC_PAUSE_MAX + 60
                else None
            ),
            "clock_error": (
                None
                if newer or (self.unseen() or 0) < CLOCK_SLOW
                else "others have blocks dated later than this machine's clock allows. If the "
                "clock is slow, this node is behind"
            ),
        }

    def _notary_text(self):
        if self.notaries is None:
            return None
        said = [
            why for why in (self.split, self._lost if not self.notaries.signed else None) if why
        ]
        if self.notaries.foul:
            foul = sorted(list(self.notaries.foul))
            said.append(
                f"{len(foul)} of your notaries cast votes that contradict each other, which honest "
                "ones never do: "
                + ", ".join(who.hex()[:16] for who in foul)
                + ". Agree on others in their place"
            )
        since = self._wanted_since
        goal = self._lacking_signed() if self.chain.anchored else None
        if (
            goal
            and since
            and time.monotonic() - since > WANTED_SECONDS
            and goal[1] not in self.chain.headers
        ):
            said.append(
                f"your notaries signed block {goal[0]}, and no neighbour has given it to this node "
                f"yet. Until it has it, what it shows above block {self.chain.settled} may be "
                "undone"
            )
        newest = max(
            (named[0] for named in (self.notaries.agreed, self.notaries.signed) if named), default=0
        )
        if not self.split and not newest and self.chain.height > SILENT:
            said.append(
                f"nothing is final yet: {self.notaries.needed} of your {len(self.notaries.who)} "
                "notaries must have started the command 'notary' first. Until then work decides. "
                "(If they have, no neighbour of this node goes by the same ones: only such pass "
                f"on what they say. The mark of this set is {self._circle()})"
            )
        elif not self.split and self.chain.height > newest + SILENT:
            said.append(
                f"enough of your notaries have agreed on nothing after block {newest}, so above "
                "that work decides. They are away, or no neighbour of this node goes by the same "
                "ones: only such pass on what they say"
            )
        return "; ".join(said) or None

    def _anchor_text(self):
        if self.chain.anchored:
            return None
        if self._way and self._way.low == 1 and self._way.next not in self.chain.headers:
            return (
                "the block named with --anchor does not lead to the first block of this network, "
                "so it is of another one. Look at --network and what goes with it, or say "
                "--anchor none"
            )
        return (
            f"this node has not got to the block named with --anchor yet ({self.chain.height} of "
            f"{self.params.anchor[0]}). Until then go by nothing it says. If it stays so, no "
            "neighbour has that block, or the anchor is wrong"
        )

    def alone(self) -> bool:
        """Whether this node has neighbours to follow, and follows none: what
        it mines, and every payment it shows as mined, may then be a chain of
        its own. (A node that was given none is meant to be the first.)"""
        if not self.targets():
            return False
        if self._heard:
            return self.silent()[1] > ALONE_SECONDS
        return stopwatch() - self._born > HEARD_SECONDS or set(self.targets()) <= self._others

    def _peer_text(self):
        """What is wrong with the neighbours. (Two that were started with
        different options, or with versions whose rules differ, once said
        nothing: each mined on by itself, and its owner took it for one of
        the network.)"""
        others, said = sorted(self._others), []
        if others:
            said.append(
                f"{', '.join(others[:3])}{' and others' if others[3:] else ''}, named with --peer, "
                f"{'is' if len(others) == 1 else 'are'} of another network: started with another "
                "--network, --bits, --spacing, --memory, --rules or --aggregate, or by a version "
                "of this program with other rules. No block and no payment goes between you"
            )
            began = {self._began[url] for url in others if url in self._began}
            if len(began) == 1:
                said.append(
                    f"It is this network but for one thing: it began with edition {min(began)} of "
                    f"the rules. To join it, start with --rules {min(began)}, and say that with "
                    "every command"
                )
        if self.alone():
            said.append(
                "No neighbour of this network has answered "
                + ("for some minutes" if self._heard else "since the start")
                + ". Until one does, this node is alone. What it mines, and payments that it "
                "shows as mined, are undone if the others have done more work meanwhile"
            )
        return ". ".join(said) or None

    def newer(self, by: int = NEWER_BY) -> int:
        """The height from which others follow later rules than this software
        knows, with clearly more work than our chain has; 0 if none do. To go
        on as if nothing were, on a branch that they have left, is the one
        thing not to do: whoever is paid there is paid nothing."""
        moved = self.notaries.moved if self.notaries else 0
        if moved:  # (whoever goes by them has no use for a branch that they left)
            return moved
        enough = to_outweigh(self.chain.total_work, self.chain.headers[self.chain.tip], by)
        return min(
            (
                first
                for work, _, _, first in list(self._beyond.values())
                if first and work >= enough
            ),
            default=0,
        )

    def unseen(self) -> int:
        """How many blocks others have that this machine's clock does not
        allow yet. One or two are a matter of seconds; more, and it is slow.
        None if there are peers and none has shown its chain yet: not known
        is not none. (After a minute it is as good an answer as there will
        be: they may be gone for good, and a claim cannot wait for ever.)

        Each peer is taken at its own word, and the highest counts, or one
        that shows less than it has would hide what the others show. It
        stands until that peer shows otherwise or our own chain outweighs it,
        also if the peer goes away; and then blocks come all the same."""
        if not self._heard and self.targets() and stopwatch() - self._born < HEARD_SECONDS:
            return None
        most, now = 0, stopwatch()
        for work, top, noticed, _ in list(self._beyond.values()):
            if work > self.chain.total_work and top > self.chain.height:
                count = top - self.chain.height
                if count >= CLOCK_SLOW:
                    count += int(now - noticed) // self.params.block_seconds
                most = max(most, count)
        return most

    def silent(self) -> tuple:
        """For how many seconds no block has come, and for how many no peer
        has shown its chain. The dates of blocks do not tell: a miner may set
        them ahead. (A peer that answers is no news. It may be a neighbour,
        cut off by the same broken line.)"""
        now, others = stopwatch(), self.targets()
        return tuple(
            max(0, int(now - then)) if others else 0 for then in (self._news_at, self._heard_at)
        )

    def _until_next_round(self, strays: int) -> None:
        """Wait, but not for long if a block has come since that joins
        nothing here: whoever sent it is on another chain, and just now
        ahead of us. (Two miners equally fast, each on a chain of its own,
        were level again by the next round, over and over: at the start of a
        network they stayed apart for a hundred blocks, and then one of them
        lost all of its own.)"""
        time.sleep(SYNC_INTERVAL / 10)
        with self._stray:
            self._stray.wait_for(
                lambda: self._strays != strays or self._stopped, 0.9 * SYNC_INTERVAL
            )

    def _note_stray(self, header, source: str = None) -> None:
        """Only one that took about the work of a block of ours counts, and
        only while its height is near ours (it could be sent for ever)."""
        if (
            -100 <= header.height - self.chain.height <= 1000
            and header.chain_id == self.params.chain_id
            and header.target // 4 <= self.chain.next_target(self.chain.tip)
        ):
            with self._slow_lane(source) if source and self.refused(source) else self._verify_slots:
                if not effort.enough(header, self.params.memory_mb):
                    if self.params.memory_mb and source:  # cheap to send, dear to look at
                        self.strike(source)
                    return
            with self._stray:
                self._strays += 1
                self._stray.notify_all()

    # ---- misbehaviour ---------------------------------------------------

    def refused(self, source: str) -> bool:
        """True while `source` is held to the slow lane for sending
        signatures that do not verify (free to make, dear to check)."""
        with self.lock:
            toil = self._toil.get(source)
            if toil is not None and time.monotonic() - toil[1] > STRIKE_SECONDS:
                del self._toil[source]
            elif toil is not None and toil[0] > TOIL_SECONDS:
                return True
            entry = self._strikes.get(source)
            if entry is None:
                return False
            if time.monotonic() - entry[1] > STRIKE_SECONDS:
                del self._strikes[source]
                return False
            return entry[0] >= STRIKES

    def strike(self, source: str) -> None:
        with self.lock:
            if len(self._strikes) > 10_000:
                self._strikes.clear()
            entry = self._strikes.setdefault(source, [0, time.monotonic()])
            entry[0] += 1

    # ---- mining --------------------------------------------------------

    def mine_one(self, miner: bytes, max_tries: int = None) -> Block:
        """Mine one block on the current tip. Returns it, or None if the tip moved.

        When signatures are to be merged, the proof is built on a second
        thread while this one mines an ordinary block with the signatures
        left in. Whichever is ready first wins: if the proof arrives, mining
        switches to the smaller block; if the ordinary block is solved
        first, it is used and the proof's chunks stay cached for next time.
        """
        with self.lock:
            version, built = self.pool.version, time.monotonic()
            pending = self.pool.payments()
            candidate = self.chain.build_block(miner, pending, self.aggregate_min, defer_proof=True)
            merge = self.chain.needs_proof(candidate)
            proving = self._proof_thread is not None and self._proof_thread.is_alive()
            if merge:
                draft, candidate = candidate, self.chain.build_block(miner, pending)
        kept, proved = None, {}
        if merge and not proving:  # leanVM proves one thing at a time per process

            def prove():
                try:
                    proved["block"] = aggregate_block(draft, self._proof_cache)
                except BaseException as error:  # a failed proof must not kill mining
                    proved["failed"] = repr(error)
                    self.last_proof_error = repr(error)

            self._proof_thread = threading.Thread(target=prove, daemon=True)
            self._proof_thread.start()
        if merge and not proving and self.prove_first:
            self._proof_thread.join()  # this miner would rather wait for the smaller block
        start = 0
        while self._running or max_tries is not None:
            if "block" in proved and kept is None:
                kept = replaced_signatures(draft)
                candidate, start = proved["block"], 0
            # (some hundredths of a second)
            tries = 4 * self.mining_threads if self.params.memory_mb else 20_000
            solved = mine(candidate, start, tries, self.params.memory_mb, self.mining_threads)
            start += tries
            if solved:
                try:
                    self.submit_block(solved, witnesses=kept if solved.proof else None)
                except (Invalid, Orphan):
                    return None
                return solved
            if self.chain.tip != candidate.header.prev:
                return None
            if "block" in proved and kept is None:
                continue  # the proof arrived during that slice: switch to it
            waiting = merge and not proving and not proved
            if (
                kept is None
                and not waiting
                and self.pool.version != version
                and time.monotonic() - built >= TEMPLATE_SECONDS
            ):
                return None  # new payments: rebuild, unless a proof is under way or in use.
                # Not for each one: a busy pool would leave no time for mining.
            if max_tries is not None and start >= max_tries and not waiting:
                return None
        return None

    def _mine_loop(self, miner: bytes) -> None:
        while self._running:
            try:
                # With blocks coming faster than their dates may go, the next
                # one must wait for the clock. Not to the second: all miners
                # would find theirs in the same instant, over and over, and
                # their chains, always equal, would never become one.
                outdated = self.newer(STOP_BY)
                if outdated:
                    self.last_mining_error = "not mining: " + OUTDATED.format(outdated)
                    time.sleep(1)
                    continue
                if not self.chain.anchored:  # (what it mined would never count)
                    self.last_mining_error = "not mining: " + self._anchor_text()
                    time.sleep(1)
                    continue
                parent = self.chain.headers[self.chain.tip]
                if parent.timestamp + 1 > self.chain._clock() + self.params.max_future_seconds:
                    time.sleep(random.random())
                    continue
                self.mine_one(miner)
            except Exception as error:  # a disk error must not end mining silently
                self.last_mining_error = repr(error)
                time.sleep(1)

    # ---- running -------------------------------------------------------

    def start(self, host: str = "127.0.0.1", port: int = 0, miner: bytes = None) -> int:
        """Start serving. Returns the port in use."""
        net.PEER_SECRETS.update(self._peer_secrets)
        self._server = net.make_server(
            host,
            port,
            lambda path: self.handle_get(path),
            lambda path, obj, source: self.handle_post(path, obj, source),
            self._answer_secret,
            self._peer_secrets.values(),
        )
        # (reading what is stored may have taken long)
        self._running, self._born = (True, stopwatch())
        self._heard_at = self._news_at = self._born
        targets = [(self._server.serve_forever, ())]
        if self.discover:
            targets.append((self._discover_loop, ()))
        else:
            targets += [(self._sync_loop, (peer,)) for peer in self.peers]
        if miner is not None:
            targets.append((self._mine_loop, (miner,)))
        targets.append((self._pool_loop, ()))
        if self.keep_signatures:
            targets.append((self._forget_loop, ()))
        for target, args in targets:
            thread = threading.Thread(target=target, args=args, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self._server.server_address[1]

    def stop(self) -> None:
        self._running = False
        self._stopped = True
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        for box in list(self._out.values()):
            box.close()
        self._close_files()

    def forget_signatures(self) -> int:
        """Let go of the signatures of old blocks, a file of blocks at a
        time. Returns how many bytes that saved."""
        saved, trouble = 0, None
        for number in self._store.forgettable(self.chain.height - self.keep_signatures):
            try:
                saved += self._store.forget(number, self.lock)
            except OSError as error:  # full, or damaged there: the file stays as it was
                if self._stopped:
                    break
                trouble = (
                    "old signatures could not be let go: "
                    f"{getattr(error, 'strerror', None) or error}"
                )
                self._disk_trouble(error)
        self.last_forget_error = trouble  # (a block stored well in between does not end this one)
        return saved

    def _forget_loop(self) -> None:
        pause = FORGET_EVERY
        while self._running:
            with contextlib.suppress(Exception):  # (tried again)
                self.forget_signatures()
            # Each try writes a file. On a full disk, not every minute.
            pause = min(FORGET_PAUSE_MAX, 2 * pause) if self.last_forget_error else FORGET_EVERY
            for _ in range(pause):
                if self._stopped:
                    return
                time.sleep(1)

    def _close_files(self) -> None:
        with self.lock:  # let a block being stored finish first
            try:
                if self._opened:
                    self._opened = False
                    self.chain.keep_balances(always=True)  # so that the next start is quick
            finally:
                for part in (self._store, self._kept):
                    if part:
                        part.close()
                for name in ("_pool_fd", "_lock_fd"):
                    if getattr(self, name) is not None:
                        os.close(getattr(self, name))
                        setattr(self, name, None)

    # ---- request handling ----------------------------------------------

    def handle_get(self, path: str):
        try:
            return self._handle_get(path)
        except Gone as error:
            return 404, {"error": str(error)}
        except (OSError, DecodeError) as error:  # a stored block has been damaged
            self._disk_trouble(error)
            return 503, {"error": "this node cannot read that from its disk"}

    def _disk_fine(self) -> None:
        """Something was written. That says nothing about blocks known to be
        damaged: those stay reported until they are mended."""
        if not self._damaged:
            self.last_disk_error = None

    def _disk_trouble(self, error) -> None:
        if isinstance(error, Damaged):
            self._damaged.add(error.block_hash)
        self.last_disk_error = (
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} {getattr(error, 'strerror', None) or error}"
        )

    def _raw_block(self, block_hash: bytes):
        """Its bytes, read without the lock, or None."""
        blocks = self.chain.blocks
        if hasattr(blocks, "raw"):
            return blocks.raw(block_hash)
        return blocks[block_hash].encode() if block_hash in blocks else None

    def _handle_get(self, path: str):
        parts = path.strip("/").split("/")
        if len(path) > 300:  # the longest real path is a token-balance proof, 210
            return 400, {"error": "bad request"}
        for name, more, answer, locked in self._ANSWERS:
            words = name.split()
            if parts[: len(words)] == words and len(parts) == len(words) + more:
                with self.lock if locked else contextlib.nullcontext():
                    reply = answer(self, *parts[len(words) :])
                if reply is None:
                    break
                return reply if isinstance(reply, tuple) else (200, reply)
        return 404, {"error": "not found"}

    # Each answer is given what follows its name in the path, and gives back what is sent, or None
    # if there is no such thing.

    def _get_raw(self, block_hash: str):
        """The block alone, for nodes and wallets. The fuller reply below adds a summary of every
        payment, which for the largest valid block is too big to send."""
        raw = self._raw_block(bytes.fromhex(block_hash))
        return None if raw is None else {"block": raw.hex()}

    def _get_slim(self, block_hash: str):
        """Without signatures, for whoever does not check them: a wallet that looks for payments. A
        node that forgot them has these too."""
        if self.params.aggregation:
            return None
        wanted, blocks = bytes.fromhex(block_hash), self.chain.blocks
        if hasattr(blocks, "slim"):
            slim = blocks.slim(wanted)
        else:
            slim = blocks[wanted].slim() if wanted in blocks else None
        return None if slim is None else {"slim": slim.hex()}

    def _get_marks(self, block_hash: str):
        if self.params.aggregation:
            return None
        raw = self._raw_block(bytes.fromhex(block_hash))
        if raw is None:
            return None
        txs = Block.decode(raw, self.params.max_txs).txs
        return {"marks": [mark(tx.encode()).hex() for tx in txs]}

    def _get_headers(self, first: str):
        start, headers = int(first), self.chain.headers
        if start < 0:
            return 400, {"error": "bad request"}
        with self.lock:
            hashes = self.chain.main[start : start + MAX_HEADERS_PER_REPLY]
        read, found = getattr(headers, "read", headers.get), []
        for h in hashes:
            try:
                found.append(read(h).encode().hex())
            except (OSError, DecodeError) as error:
                if not found:
                    raise
                self._disk_trouble(error)  # what comes before the damage is still good
                break
        return {"headers": found}

    def _get_status(self):
        chain, unseen = self.chain, self.unseen()
        return {
            "chain_id": self.params.chain_id.hex(),
            "name": self.params.name,
            "height": chain.height,
            "tip": chain.tip.hex(),
            "work": str(chain.total_work),
            "target": hex(chain.next_target(chain.tip)),
            "pending": len(self.pool),
            "peers": len(self.targets()),  # this round's set
            "known_peers": len(self.book) + len(self.peers),
            "rules": self.params.edition_at(chain.height + 1),
            "newer": self.newer(),
            "next_rules_at": next(
                (h for h, _ in self.params.changes if h > chain.height + 1), None
            ),
            "alone": self.alone(),
            "unseen": unseen,
            "silent": self.silent()[0],
            "unheard": self.silent()[1],
            "whole_from": self._store.forgotten_to() + 1 if self._store else 0,
            "settled": chain.settled,
            "heard": self._digest(),
            "circle": self._circle(),
            "words": self._words(),
            "astray": self._astray(),
            **self.troubles(),
            "undone": {t.hex(): deep for t, deep in self._undone_worst(100)},
            "aggregation": self.params.aggregation,
            "audit": self.audit,
            "merged_blocks": self._on_best_chain(self.merged),
            "audited_blocks": self._on_best_chain(self.audited),
        }

    def _get_undone(self, txid: str):
        """One by its name: whoever pays twice can add any number of others, and a list must end
        somewhere."""
        wanted = bytes.fromhex(txid)
        return {
            "deep": (self._undone_now() or {"gone": {}})["gone"].get(wanted, 0),
            "waiting": wanted in self._undone_txs,
        }

    def _get_notary(self):
        said = self.notaries.brief() if self.notaries else []
        return {"statements": [s.encode().hex() for s in said]}

    def _get_fees(self):
        """Advice, not a promise: per 1,000 bytes, the least this node takes and what a payment
        should offer to be mined next."""
        return {
            "least": self.pool.fee_rate,
            "now": self.pool.going_rate(self.params.max_txs, MAX_BLOCK_BYTES - 1000),
        }

    def _get_peers(self):
        """Only addresses that have answered us, plus our own."""
        if not self.discover:
            return None
        ours = [self.advertise] if self.advertise else []
        return {"peers": self.book.share()[: MAX_SHARED - 1] + ours}

    def _get_witness(self, block_hash: str):
        kept = self.witnesses.get(bytes.fromhex(block_hash))
        return None if kept is None else {"witnesses": [s.hex() for s in kept]}

    def _get_account_proof(self, addr: str, block_hash: str):
        return self._proof(account_key(bytes.fromhex(addr)), bytes.fromhex(block_hash))

    def _get_entry_proof(self, key: str, block_hash: str):
        return self._proof(bytes.fromhex(key), bytes.fromhex(block_hash))

    def _proof(self, key: bytes, block_hash: bytes):
        header = self.chain.headers.get(block_hash)
        # Recent blocks of the best chain only: rebuilding old
        # balances on request would hand anyone a way to keep us busy.
        if (
            not valid_key(key)
            or header is None
            or header.height < self.chain.height - PROOF_DEPTH
            or header.height > self.chain.height
            or self.chain.main[header.height] != block_hash
        ):
            return None
        state = self.chain.held(block_hash)
        if state is None:  # let go early, after very full blocks
            return 404, {"error": "balances that old are not kept"}
        return {"proof": entry_proof(state, key)}

    def _get_token(self, token: str):
        found = self.chain.token(bytes.fromhex(token))
        if found is None:
            return None
        return {"issuer": found[0].hex(), "supply": found[1], "name": found[2].hex()}

    def _get_token_balance(self, token: str, holder: str):
        token, holder = bytes.fromhex(token), bytes.fromhex(holder)
        if len(token) != HASH_LEN or len(holder) != HASH_LEN:
            return 400, {"error": "bad request"}
        return {"balance": self.chain.token_balance(token, holder)}

    def _get_escrow(self, name: str):
        found = self.chain.escrow(bytes.fromhex(name))
        if found is None:
            return None
        asset, amount, sender, recipient, hashlock, deadline = found
        return {
            "asset": "coin" if asset == ZERO_HASH else asset.hex(),
            "amount": amount,
            "sender": sender.hex(),
            "recipient": recipient.hex(),
            "hashlock": hashlock.hex(),
            "deadline": deadline,
            "height": self.chain.height,
        }

    def _get_account(self, addr: str):
        addr = bytes.fromhex(addr)
        if len(addr) != HASH_LEN:
            return 400, {"error": "bad address"}
        balance, nonce = self.chain.account(addr)
        return {"balance": balance, "nonce": nonce, "pending": len(self.pool.queue(addr, nonce))}

    def _get_block(self, block_hash: str):
        return self._shown(self.chain.blocks.get(bytes.fromhex(block_hash)))

    def _get_block_at(self, height: str):
        height, chain = int(height), self.chain
        return self._shown(
            chain.blocks[chain.main[height]] if 0 <= height <= chain.height else None
        )

    @staticmethod
    def _shown(block):
        if block is None:
            return None
        header = block.header
        raw = None if block.forgotten else block.encode()
        return {
            "block": raw and raw.hex(),
            "hash": block.hash.hex(),
            "bytes": raw and len(raw),
            "proof_bytes": len(block.proof),
            "unsigned_txs": 0 if block.forgotten else sum(1 for t in block.txs if not t.sig),
            "forgotten": bool(block.forgotten),
            "height": header.height,
            "miner": header.miner.hex(),
            "timestamp": header.timestamp,
            "txs": [
                {
                    "txid": t.txid.hex(),
                    "from": t.sender.hex(),
                    "fee": t.fee,
                    "action": t.kind or "pay",
                    "secret": t.action[2].hex() if t.kind == "claim" else None,
                    "expires": t.expires,
                    "outputs": [[to.hex(), amount] for to, amount in t.outputs],
                }
                for t in block.txs
            ],
        }

    # The path, how many words follow it, the answer, and whether that is given under the lock.
    # What must be read from disk is read without it: somebody asking for old headers all day
    # stopped the whole node.
    _ANSWERS = (
        ("block raw", 1, _get_raw, False),
        ("block slim", 1, _get_slim, False),
        ("block marks", 1, _get_marks, False),
        ("headers from", 1, _get_headers, False),
        ("status", 0, _get_status, True),
        ("undone", 1, _get_undone, True),
        ("notary", 0, _get_notary, True),
        ("fees", 0, _get_fees, True),
        ("peers", 0, _get_peers, True),
        ("witness", 1, _get_witness, True),
        ("block hash", 1, _get_block, True),
        ("block height", 1, _get_block_at, True),
        ("proof account", 2, _get_account_proof, True),
        ("proof entry", 2, _get_entry_proof, True),
        ("token", 1, _get_token, True),
        ("tokenbalance", 2, _get_token_balance, True),
        ("escrow", 1, _get_escrow, True),
        ("account", 1, _get_account, True),
    )

    def _on_best_chain(self, hashes: set) -> int:
        """How many of these blocks are on the best chain. Counted again
        only when the tip has moved, and only over blocks that carry proofs."""
        chain, key = self.chain, id(hashes)
        if self._counts.get(key, (None,))[0] != (self.chain.tip, len(hashes)):
            self._counts[key] = (
                (chain.tip, len(hashes)),
                sum(
                    1
                    for h in hashes
                    if h in chain.headers
                    and chain.headers[h].height <= chain.height
                    and chain.main[chain.headers[h].height] == h
                ),
            )
        return self._counts[key][1]

    def _lacking(self, marks: list) -> list:
        """Places of the payments that somebody offers and we want. (One that
        was refused is wanted again once the pool or the chain has changed.)
        Everybody who offers one is asked, also if another was asked a moment
        ago. To wait for that one was tried: it saved next to nothing, and
        let strangers hold payments back and break up a sender's order."""
        with self.lock:
            state = self.chain.tip, self.pool.version
            return [
                i
                for i, name in enumerate(marks)
                if self._unwanted.get(name) != state and not self._settled(self._recent.get(name))
            ]

    def _settled(self, tx) -> bool:
        """True if this payment waits here or its number has been used. That
        we have seen it is not enough: it may have been pushed out of a full
        pool, or have come in a block that lost, and must then get in again.
        (Under the lock.)"""
        if tx is None:
            return False
        waiting = self.pool.get((tx.sender, tx.nonce))
        return (
            waiting is not None
            and waiting.txid == tx.txid
            or tx.nonce < self.chain.account(tx.sender)[1]
        )

    def _several(self, given: list, source: str) -> tuple:
        """Payments that came in one message, each as if it had come alone.
        Whoever sends false ones is stopped at the first that is held back.
        The answer says how many were looked at: the others may be sent again."""
        if not isinstance(given, list) or len(given) > OFFER_MAX:
            raise ValueError("not a list of payments")
        end, taken, seen = time.monotonic() + BATCH_SECONDS, 0, 0
        for text in given:
            if time.monotonic() > end:
                break
            slow = bool(source) and self.refused(source)
            raw = unpack(text)
            status, reply = self.handle_post("/tx", {"tx": raw.hex()}, source)
            taken, seen = taken + (status == 200), seen + 1
            if status == 400 and reply["error"].startswith((FULL, SAME, TAKEN, "fee too low")):
                # (Only what no other payment can mend: one that lacks its
                # predecessor is wanted as soon as that is here.)
                with self.lock:
                    self._unwanted[mark(raw)] = self.chain.tip, self.pool.version
                    while len(self._unwanted) > REFUSALS:
                        self._unwanted.popitem(last=False)
            elif status not in (200, 400):
                return status, {"error": "not all were looked at", "taken": taken, "seen": seen}
            if slow:
                break
        return 200, {"taken": taken, "seen": seen}

    def _is_coming(self, block_hash: bytes, most: float = COMING_SECONDS) -> bool:
        """True if the block came while we waited for it. Several neighbours
        have a new block at once, and the first that was asked is about to
        send it. The others are kept waiting for a tenth of the time between
        blocks, counted from the first time anybody was asked: so whoever
        asks to be asked, and then sends nothing, wins that once and no more.
        `most` keeps it from adding up along a row of nodes: somebody who
        signs one payment twice makes a block that lacks one everywhere."""
        with self.lock:
            first = self._coming.get(block_hash)
            if first is None:
                self._coming[block_hash] = time.monotonic()
                while len(self._coming) > 1000:
                    self._coming.popitem(last=False)
                return False
        until = first + min(most, COMING_SECONDS, self.params.block_seconds / 10)
        while time.monotonic() < until and not self._stopped:
            if block_hash in self.chain.headers:
                break
            time.sleep(0.02)
        with self.lock:  # (and all that follows from it is done)
            return block_hash in self.chain.headers

    def _several_blocks(self, payload: dict) -> tuple:
        """Whole blocks, as many of those named as go into one answer, in
        that order, up to the first that we do not have."""
        wish, most = names(payload["hashes"], AHEAD_BLOCKS), payload["most"]
        if type(most) is not int:
            raise ValueError("not a size")
        found, size = [], 0
        for block_hash in wish:
            try:
                raw = self._raw_block(block_hash)
            except OSError:
                if not found:
                    raise
                break  # (what comes before the damage is still good)
            if raw is None or found and size + len(raw) > min(most, AHEAD_BYTES):
                break
            found.append(pack(raw))
            size += len(raw)
        return 200, {"blocks": found}

    def _parts(self, payload: dict) -> tuple:
        """Some of the payments of a block that we have."""
        raw, places = self._raw_block(bytes.fromhex(payload["block"])), payload["places"]
        if raw is None:
            return 404, {"error": "not found"}
        txs = Block.decode(raw, self.params.max_txs).txs
        if not isinstance(places, list) or len(places) > len(txs):
            raise ValueError("not places in that block")
        found, size = {}, 0
        for i in places:  # as many as go into one answer; the rest are asked for again
            if type(i) is int and 0 <= i < len(txs) and size < BATCH_BYTES:
                part = txs[i].encode()
                found[str(i)] = pack(part)
                size += len(part)
        return 200, {"txs": found}

    def _short_block(self, payload: dict, source: str = None) -> tuple:
        """A block as its header and the marks of its payments. Its header is
        looked at first: without its work done, nobody learns or costs us
        anything here. Nothing is kept between this message and the next."""
        header, marks = decode_header(bytes.fromhex(payload["header"])), names(
            payload["marks"], self.params.max_txs
        )
        try:
            if header.height + MAX_PUSH_DEPTH < self.chain.height:
                raise Invalid("too far below the tip; this node accepts it only through sync")
            self._work_first(header, False, source)
            with self.lock:
                if self._look_at_head(header, False):
                    return 200, {"new": False}
            given = payload.get("txs", {})
            txs, lacking = put_together(marks, given, self._recent, Tx.decode)
            if lacking and not given and self._is_coming(header.hash, COMING_EACH * len(lacking)):
                return 200, {"new": False}
            if lacking:
                return 200, {"want": lacking}
            return 200, {"new": self.submit_block(Block(header, txs))}
        except (Orphan, Newer):
            self._note_stray(header, source)
            raise

    def handle_post(self, path: str, payload: dict, source: str = None):
        try:
            if path == "/tx":
                tx = Tx.decode(bytes.fromhex(payload["tx"]))
                self.submit_tx(tx, penalised=bool(source) and self.refused(source), source=source)
                return 200, {"txid": tx.txid.hex()}
            if path == "/notary":
                return 200, {"news": self.hear(decode_all(payload["statements"]), source or "")}
            if path == "/words":
                have = payload["have"]
                if have is None:  # (passed on: no answer is waited for)
                    return 200, {
                        "news": self.hear_words(
                            decode_all(payload["words"], MOST_WORDS, Word), source or ""
                        )
                    }
                if (
                    not isinstance(have, list)
                    or len(have) > MOST_WORDS
                    or not all(isinstance(i, str) for i in have)
                ):
                    raise ValueError("malformed list of words")
                if self.roll is None:
                    return 200, {"words": [], "lacks": []}
                self.hear_words(decode_all(payload["words"], MOST_WORDS, Word), source or "")
                return 200, {
                    "words": [w.encode().hex() for w in self.roll.but(set(have))],
                    "lacks": sorted(set(have) - {w.id for w in self.roll.all()}),
                }
            if path == "/have":
                return 200, {"want": self._lacking(names(payload["txs"], OFFER_MAX))}
            if path == "/txs":
                return self._several(payload["txs"], source)
            if path == "/blocks":
                return self._several_blocks(payload)
            if path == "/parts" and not self.params.aggregation:
                return self._parts(payload)
            if path == "/short" and not self.params.aggregation:
                return self._short_block(payload, source)
            if path == "/hello" and self.discover:
                # A node telling us where it is. It may only name the
                # address it is calling from, so nobody can fill our table
                # with other people's addresses or point us at a victim.
                url = payload["url"]
                parsed = parse_peer(url, self.book.allow_private)
                if parsed is None or source is None or str(parsed[0]) != source:
                    return 400, {"error": "an address must be the one you are calling from"}
                with self.lock:
                    return 200, {"added": self.book.add(url, "hello:" + source)}
            if path == "/block":
                block = Block.decode(
                    bytes.fromhex(payload["block"]), self.params.max_txs, self.params.aggregation
                )
                try:
                    self._work_first(block.header, False, source)
                    return 200, {"new": self.submit_block(block)}
                except (Orphan, Newer):
                    self._note_stray(block.header, source)
                    raise
        except CannotCheck as error:
            return 503, {"error": str(error)}  # our fault, not the sender's
        except Damaged as error:
            self._disk_trouble(error)
            return 503, {"error": "this node cannot read its own disk"}
        except OSError as error:  # full, most often
            self._disk_trouble(error)
            return 503, {"error": "this node cannot write to its disk"}
        except Invalid as error:
            # Junk that costs nothing to make counts against whoever sent it.
            if source and (
                str(error) == "bad signature"
                or str(error) == NO_WORK
                and self.params.memory_mb
                or "aggregate proof" in str(error)
                or str(error).startswith(BROKEN)
            ):
                self.strike(source)
            if str(error).startswith("node is busy"):
                return 429, {"error": str(error)}
            return 400, {"error": str(error)}  # our own fixed messages only
        except Orphan:
            return 409, {"error": "unknown parent"}
        return 404, {"error": "not found"}
