package goclient

// ChildArg is the marker argv[1] that switches the single qwdtt binary
// into go_client child mode (self-reexec). The parent spawns itself with
// this marker followed by the usual go_client CLI flags.
const ChildArg = "__GO_CLIENT_CHILD__"
