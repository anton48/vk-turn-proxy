# Vendored fork of `pion/dtls` v3.0.10

Upstream: https://github.com/pion/dtls — **MIT**, see `LICENSE` (kept verbatim;
MIT inside our GPL-3 tree, like the other Pion sources).

The whole module is vendored (every file, examples and tests included), and
the ROOT `go.mod` replaces `github.com/pion/dtls/v3` with this tree: the
server — its SRTP listener, its legacy DTLS listener and its WRAP listener —
`client/` and `pkg/proxy` are all built on it. That is unlike
`third_party/pion-turn`, whose replace lives in `tools/turn-relay` alone and
must never reach the server. What this fork changes for each of them:

- The first divergence does nothing unless a caller sets its fields, and only
  `server/srtpwrap` sets them.
- The second applies to EVERY consumer: each `Close` of a connection whose
  handshake is done writes its close_notify before the reader is stopped,
  where upstream wrote it after and lost it about once in forty closes behind
  a quiet moment. Measured in the legacy shape too (`dtls.Listen` over UDP,
  the tunnel's data on the DTLS connection itself, 200 sessions closed 80 ms
  behind their last packet): closed by the client, the server's `Read` saw the
  end 198 times with upstream's order and 200 with this; closed by the server,
  200 and 200. A connection whose handshake is not done says no goodbye, as
  upstream. One thing differs besides: `Close` returns when the goodbye's
  write returns, with the reader still running — upstream's stopped reader
  had closed the underlying connection meanwhile, which freed a write blocked
  in an underlay that `Close` unblocks (measured over one: upstream's `Close`
  returns at once, this one not before the write). No consumer here has such
  an underlay:
  the three listeners write to a UDP socket, and `client/` and `pkg/proxy`
  to an in-memory packet pipe with no limit (`connutil.AsyncPacketPipe`). A
  new consumer whose underlay can block on a write is asked this first.

The repository's other modules — `ios/WireGuardBridge`, `tools/turn-relay` —
have `go.mod` files of their own, where the root's replace does not apply:
they are built on upstream's.

**TWO deliberate divergences**, guarded by `FORK.patch`:

| # | divergence | files |
|---|---|---|
| 1 | `Config.HelloVerifiedSequence`: a server's handshake may begin at the ClientHello that brings a cookie back — the caller has exchanged the cookie itself, without state; `Config.HelloVerifiedRecord` names the record that hello came in | `config.go`, `handshaker.go`, `conn.go`, `flight0handler.go` |
| 2 | `Close` writes its close_notify before it stops the connection's own reader | `conn.go` |

Why: pion's server makes its cookie at random and keeps it in the connection,
so a connection has to exist before the first ClientHello is answered — and a
ClientHello costs its sender one packet and may name any source address. The
SRTP listener (`server/srtpwrap`) was filled by forged hellos: first without
bound (memory), then, bounded, to the point where no real handshake kept its
place. RFC 6347 4.2.1 has the answer — a cookie that is a MAC of the client's
address, checked with no state — and the listener's demux does that exchange
itself now. What it then needs of pion is to take up a handshake whose first
hello is numbered 1 and already carries a cookie: upstream takes the first
hello at message sequence 0 only, numbers its own messages and its epoch-0
records from 0, and has no hook for the cookie.

With `HelloVerifiedSequence` set to N > 0 on a server: the reassembly and
`flight0Parse` begin at message sequence N, no HelloVerifyRequest is sent
(as with `InsecureSkipVerifyHello`), and the server's handshake messages are
numbered from N — what a client expects behind N cookie exchanges. Its
epoch-0 records are numbered from `HelloVerifiedRecord`, the record number of
that hello: RFC 6347 4.2.1 has the first ServerHello take it, so that answers
given without state never share a number (upstream counts its own records,
which an exchange without state cannot). In a handshake that loses nothing the
wire is upstream's: cookie at message 0 in record 0, ServerHello at message 1
in record 1. With `HelloVerifiedSequence` at zero this divergence changes
nothing (the second one, below, does not ask).

Why the second: `close` cancelled the handshaker and the reader first and
wrote the close_notify after. A cancelled reader ends with `close(false)`,
which closes the socket's wrapper (`netctx`), and the wrapper refuses every
write from then on — so a goodbye that lost that race was refused, and its
error is discarded by design. Measured on the SRTP listener, whose sessions
end by that goodbye: 8 of 300 closes behind a quiet moment said nothing, and
the peer waited out its own staleness instead (two minutes on our client).
With the write ahead of the two cancels: 300 of 300. `server/srtpwrap`'s
`TestTheGoodbyeIsWrittenBeforeItsReaderIsStopped` stages the race (a write
parked in the socket holds the connection's lock while `Close` goes on).

Re-apply recipe (after an upstream bump): add the two fields to `Config`
(`config.go`) and its twin to `handshakeConfig` (`handshaker.go`); in
`createConn` (`conn.go`) hand it over and, behind `conn.setLocalEpoch(0)`, set
`fragmentBuffer.currentMessageSequenceNumber` and `state.handshakeSendSequence`
from it and `state.localSequenceNumber` from `HelloVerifiedRecord`; in `flight0Parse`
(`flight0handler.go`) pull the first hello at that sequence and go to flight 4
when it is set. For the second divergence: in `close` (`conn.go`) move the
close_notify block above `cancelHandshaker()` / `cancelHandshakeReader()`.
Then regenerate `FORK.patch`:

    cd third_party/pion-dtls && UPDATE_FORK_PATCH=1 go test . -run TestForkDiverges

Upstream's own tests of the package run in the gate (`tools/test.sh`) and in
CI beside the guard.

`TestForkDivergesFromUpstreamExactlyHere` (`fork_upstream_diff_test.go`) diffs
this tree against pristine upstream in the module cache and compares the
result with `FORK.patch` — the fork, in full. It FATALS when upstream is not
in the cache (`go mod download github.com/pion/dtls/v3@v3.0.10`).
