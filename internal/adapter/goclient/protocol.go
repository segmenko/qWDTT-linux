package goclient

// Protocol messages for communication with go_client subprocess via stdin/stdout.

// Commands sent to go_client stdin
const (
	CmdPause        = "PAUSE"
	CmdResume       = "RESUME"
	CmdScreenOff    = "SCREEN_OFF"
	CmdScreenOn     = "SCREEN_ON"
	CmdStop         = "STOP"
)

// Stdout message prefixes from go_client
const (
	PrefixCaptchaSolve = "CAPTCHA_SOLVE|"
	PrefixVKAuthReq    = "VK_AUTH_REQUIRED|"
	PrefixPingResult   = "PING_RESULT|"
	PrefixPingError    = "PING_ERROR|"
	PrefixHashCheckStart = "HASH_CHECK_START|"
	PrefixHashCheck      = "HASH_CHECK|"
	PrefixRawConf        = "RAWCONF:"
)

// WireGuard config marker
const WGConfigMarker = "╔══════════════ WireGuard Конфиг"

// Event types emitted by adapter to qWDTT connect layer
type EventType string

const (
	EventState      EventType = "state"
	EventLog        EventType = "log"
	EventError      EventType = "error"
	EventStats      EventType = "stats"
	EventCaptcha    EventType = "captcha_required"
	EventConfig     EventType = "config"      // WireGuard config or RAWCONF received
	EventVKAuth     EventType = "vk_auth_required"
	EventWorkersDone EventType = "workers_completed"
)

// Event represents an event from go_client
type Event struct {
	Type      EventType
	Status    string
	Level     string
	Message   string
	Name      string
	Data      string
	RxBytes   int64
	TxBytes   int64
	Workers   int32
}

// ConfigReceived holds parsed configuration from go_client
type ConfigReceived struct {
	Type   string // "wireguard" or "rawconf"
	Raw    string // full config string
	IP     string // for RAWCONF
	DNS    string // for RAWCONF
	MTU    int    // for RAWCONF
}

// TurnCredsPayload represents TURN credentials from go_client TURN_CREDS protocol
type TurnCredsPayload struct {
	User  string
	Pass  string
	URLs  []string
	Error string
}

// WireGuard config markers
const (
	WGConfigStart = "╔══════════════ WireGuard Конфиг"
	WGConfigEnd   = "╚══════════════════════════════════════════════╝"
)
