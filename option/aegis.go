package option

type AegisOutboundOptions struct {
	DialerOptions
	ServerOptions
	OutboundTLSOptionsContainer
	Password        string `json:"password"`
	ServerPubkeyB64 string `json:"server_pubkey_b64"`
	Host            string `json:"host,omitempty"`
	Path            string `json:"path,omitempty"`
}
