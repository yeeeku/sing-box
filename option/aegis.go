package option

type AegisOutboundOptions struct {
	DialerOptions
	ServerOptions
	OutboundTLSOptionsContainer
	Password        string `json:"password"`
	ServerPubkeyB64 string `json:"server_pubkey_b64"`
	Host            string `json:"host,omitempty"`
	Path            string `json:"path,omitempty"`
	// Mux enables v2 multiplexing (many logical streams over a small
	// pool of long-lived TLS+Aegis conns). Cuts the connection-count
	// signal that DPI uses. Requires the server to support v2 mux
	// frames (aegis-server c0d5b18+, tag v1.19.25-aegis-mux on the
	// fork) -- old servers will reject Mux* frame types.
	Mux bool `json:"mux,omitempty"`
}
