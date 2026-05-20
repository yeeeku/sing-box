package aegis

// Aegis-Stream outbound for sing-box.
//
// Layered (outermost -> innermost):
//   TCP -> TLS 1.3 -> HTTP/1.1 Upgrade (disguised) -> Aegis frames (ChaCha20-Poly1305)
//
// The transport layer (kx.go / frame.go / handshake.go / conn.go) is the
// same protocol as the mihomo-side implementation; this file is the
// sing-box adapter that wires it into the framework's outbound system.

import (
	"context"
	"encoding/base64"
	"net"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.AegisOutboundOptions](registry, C.TypeAegis, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	dialer    tls.Dialer
	server    M.Socksaddr
	tlsConfig tls.Config

	password  string
	serverPub [32]byte
	host      string
	path      string

	logger log.ContextLogger
}

func NewOutbound(
	ctx context.Context,
	router adapter.Router,
	logger log.ContextLogger,
	tag string,
	options option.AegisOutboundOptions,
) (adapter.Outbound, error) {
	if options.Password == "" {
		return nil, E.New("aegis: empty password")
	}
	if options.ServerPubkeyB64 == "" {
		return nil, E.New("aegis: missing server_pubkey_b64")
	}
	pubBytes, err := base64.StdEncoding.DecodeString(options.ServerPubkeyB64)
	if err != nil {
		return nil, E.Cause(err, "aegis: bad server_pubkey_b64")
	}
	if len(pubBytes) != 32 {
		return nil, E.New("aegis: server_pubkey_b64 must decode to 32 bytes, got ", len(pubBytes))
	}

	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}

	out := &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeAegis, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		server:  options.ServerOptions.Build(),
		logger:  logger,

		password: options.Password,
		host:     options.Host,
		path:     options.Path,
	}
	copy(out.serverPub[:], pubBytes)
	if out.host == "" {
		out.host = options.Server
	}
	if out.path == "" {
		out.path = "/"
	}

	tlsConfig, err := tls.NewClient(ctx, logger, options.Server, *options.TLS)
	if err != nil {
		return nil, err
	}
	out.tlsConfig = tlsConfig

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}
	out.dialer = tls.NewDialer(outboundDialer, tlsConfig)

	return out, nil
}

// DialContext is the sing-box outbound entry point. It dials the underlying
// TLS connection, runs the Aegis handshake + Connect frame, and returns a
// net.Conn that surfaces the (decrypted) payload bytes.
func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, os.ErrInvalid
	}

	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination

	h.logger.InfoContext(ctx, "outbound connection to ", destination)

	tlsConn, err := h.dialer.DialTLSContext(ctx, h.server)
	if err != nil {
		return nil, E.Cause(err, "aegis: dial tls")
	}

	ephSk, _, err := GenerateEphemeralKeypair()
	if err != nil {
		tlsConn.Close()
		return nil, E.Cause(err, "aegis: gen ephemeral")
	}

	cfg := ClientConfig{
		EphSk:      ephSk,
		ServerPub:  h.serverPub,
		UserSecret: DeriveUserSecret(h.password),
		Host:       h.host,
		Path:       h.path,
	}

	targetHost := destination.AddrString()
	targetPort := destination.Port

	ac, err := Open(tlsConn, cfg, targetHost, targetPort)
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	return ac, nil
}

// ListenPacket implements the UDP-over-TCP path. Opens a fresh TLS + Aegis
// session, sends a UdpAssociate frame (instead of Connect), and returns
// a net.PacketConn that wraps every datagram in a FrameUdpData on the
// underlying Aegis stream.
//
// `destination` here is just used by upstream routing/metadata; each UDP
// packet's actual destination is encoded inside its UdpData frame.
func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination

	h.logger.InfoContext(ctx, "outbound UDP (UoT) to ", destination)

	tlsConn, err := h.dialer.DialTLSContext(ctx, h.server)
	if err != nil {
		return nil, E.Cause(err, "aegis: dial tls (udp)")
	}

	ephSk, _, err := GenerateEphemeralKeypair()
	if err != nil {
		tlsConn.Close()
		return nil, E.Cause(err, "aegis: gen ephemeral (udp)")
	}

	cfg := ClientConfig{
		EphSk:      ephSk,
		ServerPub:  h.serverPub,
		UserSecret: DeriveUserSecret(h.password),
		Host:       h.host,
		Path:       h.path,
	}

	pc, err := OpenUDP(tlsConn, cfg)
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	return pc, nil
}
