package creds

// TurnParams — конфигурация TURN.
type TurnParams struct {
	Hosts    []string
	Port     string
	Hashes   []string
	WrapKey  []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode string // "audio" or "video" — RTP masking mode
	// NoDTLS: пропустить DTLS и идти RTP-obfs AEAD напрямую поверх TURN relay.
	NoDTLS bool
	// RawMode: raw-IP без WireGuard.
	RawMode bool
	// Transport: транспорт до TURN-relay — "udp" (по умолчанию) или "tcp".
	Transport string
}

// Credentials — учетные данные TURN.
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}

// VKCredentials — учетные данные VK приложения.
type VKCredentials struct {
	ClientID     string
	ClientSecret string
}
