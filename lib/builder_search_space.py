"""Deterministic enumeration of the parameter ranges supported by the builder."""
from itertools import chain, count, islice, product, zip_longest

POSITIONS = ("1", "2", "host", "host+1", "midsld", "sniext+1", "endhost-1")
TTL = range(1, 13)
TCP_REPEATS = range(1, 21)
QUIC_REPEATS = range(1, 21)
QUIC_FRAGMENTS = (8, 16, 32, 64)
TCP_FRAGMENTS = range(24, 65, 8)
WINDOWS = range(1, 65536)
WINDOW_PRIORITIES = (1, 64, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65535)
SCALES = range(15)
TCP_SHIFT_LIMIT = 66000
TCP_SHIFT_PRIORITIES = (-10000, -66000, -60000, -1000, -1, 1, 1000, 10000, 60000, 66000)
TCP_TIMESTAMP_LIMIT = 600000
UDP_LENGTHS = range(-32, 65)
SEQUENCE_OVERLAPS = range(1025)
OVERLAP_PRIORITIES = (0, 1, 2, 16, 32, 64, 128, 256, 512, 568, 620, 681, 1024)
FAKE_TLS = ("tls_clienthello_www_google_com", "fake_default_tls", "builder_zero")
FAKE_QUIC = ("quic_initial_www_google_com", "fake_default_quic", "builder_zero")
SYN = {"syndata", "wsize", "wssize", "synack_split"}


def combinations(*axes):
    """Introduce new values on every axis without materializing the whole product."""
    pools = [[] for _ in axes]
    inputs = [iter(axis) for axis in axes]
    while True:
        introduced = []
        for slot, values in enumerate(inputs):
            value = next(values, None)
            if value is not None:
                pools[slot].append(value)
                introduced.append(slot)
        if not introduced or any(not pool for pool in pools):
            return
        for slot in introduced:
            # Earlier axes exclude their new value so every tuple is visited once.
            eligible = [pool[:-1] if key in introduced and key < slot else pool
                        for key, pool in enumerate(pools)]
            eligible[slot] = pools[slot][-1:]
            yield from product(*eligible)


def methods(name, *axes):
    for values in combinations(*axes):
        yield (":".join((name, *(item for item in values if item))),)


def args_for(key, values):
    return (f"{key}={value}" for value in values)


def prioritized(values, first):
    yield from first
    priority = set(first)
    yield from (value for value in values if value not in priority)


def fooling():
    flags = ("", "tcp_flags_set=psh", "tcp_flags_unset=psh", "tcp_flags_set=fin", "tcp_flags_set=rst")
    ttl_choices = ("", *(f"ip_ttl={value}:ip6_ttl={value}" for value in TTL),
                   *(f"ip_autottl={delta},1-12:ip6_autottl={delta},1-12" for delta in range(-3, 4)))
    shifts = range(-TCP_SHIFT_LIMIT, TCP_SHIFT_LIMIT + 1)
    timestamps = range(-TCP_TIMESTAMP_LIMIT, TCP_TIMESTAMP_LIMIT + 1)
    seq = chain(("",), args_for("tcp_seq", prioritized(shifts, TCP_SHIFT_PRIORITIES)))
    ack = chain(("",), args_for("tcp_ack", prioritized(shifts, TCP_SHIFT_PRIORITIES)))
    stamp = chain(("", "tcp_ts_up"), args_for("tcp_ts", prioritized(timestamps, (-600000, -60000, -1, 1, 60000, 600000))))
    for options in combinations(("", "badsum"), ("", "tcp_md5"), flags, ttl_choices, seq, ack, stamp):
        yield ":".join(filter(None, options))

def tcp_families():
    yield methods("fake", args_for("blob", FAKE_TLS), args_for("repeats", TCP_REPEATS), fooling())
    for method in ("multisplit", "multidisorder"):
        yield methods(method, args_for("pos", POSITIONS), args_for("seqovl", prioritized(SEQUENCE_OVERLAPS, OVERLAP_PRIORITIES)))
    for method in ("fakedsplit", "fakeddisorder"):
        yield methods(method, args_for("pos", POSITIONS), fooling(), args_for("repeats", TCP_REPEATS))
    yield methods("hostfakesplit", ("", "host=www.google.com"), args_for("midhost", POSITIONS), fooling())
    yield methods("oob", args_for("pos", POSITIONS))
    yield methods("zc_byedpi", args_for("tlsrec", POSITIONS))
    yield methods("tcpseg", args_for("pos", (f"0,{end}" for end in POSITIONS)), args_for("seqovl", SEQUENCE_OVERLAPS))
    yield methods("pktmod", chain(("ip_id=rnd", "ip_id=zero"), (value for value in fooling() if value)))
    yield ((f"send:ipfrag:ipfrag_pos_tcp={pos}", "drop") for pos in TCP_FRAGMENTS)
    yield methods("syndata", ("", *args_for("blob", FAKE_TLS)), fooling())
    for method in ("wsize", "wssize"):
        yield methods(method, args_for("wsize", prioritized(WINDOWS, WINDOW_PRIORITIES)), args_for("scale", SCALES))
    yield methods("synack_split", args_for("mode", ("syn", "synack", "acksyn")))


def quic_families():
    yield methods("fake", args_for("blob", FAKE_QUIC), args_for("repeats", QUIC_REPEATS),
                  ("", "badsum", *args_for("ip_ttl", TTL), "ip_autottl=-1,1-12"))
    yield ((f"send:ipfrag:ipfrag_pos_udp={pos}", "drop") for pos in QUIC_FRAGMENTS)
    yield methods("udplen", args_for("increment", (size for size in UDP_LENGTHS if size)),
                  ("", "pattern=builder_zero"))
    yield methods("pktmod", ("ip_id=rnd", "ip_id=zero"))


def http_families():
    yield methods("http_hostcase", args_for("spell", ("".join(value)
                                                      for value in product(*zip("host", "HOST")))))
    for name in ("http_domcase", "http_methodeol", "http_unixeol"):
        yield [(name,)]
    for name in ("multisplit", "multidisorder"):
        yield methods(name, args_for("pos", POSITIONS))


def exhaustive_candidates(phase, tested=(), start=0, *, include_syn=True, families=None, legacy_order=False):
    """Interleave growing chain lengths with newly generated parameter variants."""
    if families is None:
        families = (quic_families() if phase == "youtube-quic" else
                    http_families() if phase == "user-http" else tcp_families())
    skipped = {tuple(candidate) for candidate in tested}
    source = chain.from_iterable(zip_longest(*families))
    variants = []
    seen = set()
    drained = False
    repeatable = False

    def load_variant(index):
        nonlocal drained, repeatable
        while index >= len(variants) and not drained:
            for atom in source:
                if atom is None or atom in seen or (not include_syn and atom[0].partition(":")[0] in SYN):
                    continue
                seen.add(atom)
                variants.append(atom)
                repeatable |= len(atom) == 1
                break
            else:
                drained = True
        return index < len(variants)

    def frontier(length, newest):
        # The first occurrence of the newest variant makes every ordered chain unique.
        for slot in range(length):
            for before in product(range(newest), repeat=slot):
                for after in product(range(newest + 1), repeat=length - slot - 1):
                    selected = [variants[index] for index in (*before, newest, *after)]
                    syn_count = sum(part[0].partition(":")[0] in SYN for part in selected)
                    if 0 < syn_count < length or sum(len(part) > 1 for part in selected) > 1:
                        continue
                    candidate = tuple(chain.from_iterable(selected))
                    if candidate not in skipped:
                        yield candidate

    def legacy_chains(length):
        for newest in count():
            if not load_variant(newest):
                return
            yield from frontier(length, newest)

    def growing_chains():
        for diagonal in count():
            load_variant(diagonal)
            for newest in range(min(diagonal + 1, len(variants))):
                yield from frontier(diagonal - newest + 1, newest)
            if drained and not repeatable and diagonal >= len(variants) - 1:
                return

    if legacy_order:
        # Reconstruct already tested candidates from saved 1.3.2 cursors.
        candidates = (candidate for candidate in chain.from_iterable(
            zip_longest(*(legacy_chains(length) for length in (1, 2, 3)))
        ) if candidate is not None)
    else:
        candidates = growing_chains()
    return enumerate(islice(candidates, start, None), start)
