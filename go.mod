module github.com/tsuna/quicssh

go 1.27.0

require (
	github.com/quic-go/quic-go v0.62.0
	github.com/urfave/cli/v2 v2.27.7
	github.com/vishvananda/netlink v1.3.1
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/cpuguy83/go-md2man/v2 v2.0.7 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/vishvananda/netns v0.0.5 // indirect
	github.com/xrash/smetrics v0.0.0-20261013231157-39c47d93efba // indirect
	golang.org/x/crypto v0.61.0 // indirect
)

replace github.com/quic-go/quic-go => github.com/tsuna/quic-go v0.0.0-20261211185345-6f75565c4835
