// A hand-written module covering what changes the result. Not built.
module example.com/app

go 1.21

toolchain go1.21.5

require (
	github.com/gin-gonic/gin v1.6.3
	golang.org/x/text v0.3.5 // indirect
	golang.org/x/net v0.0.0-20210226172049-e18ecbb05110 // indirect
	github.com/dgrijalva/jwt-go v3.2.0+incompatible
	"github.com/quoted/mod" v1.0.0
	github.com/old/lib v1.1.0 // indirect; kept for the plugin API
	github.com/local/fork v0.4.0
	github.com/pinned/only v1.2.0
	github.com/skipped/mod v1.3.0
)

require golang.org/x/crypto v0.0.0-20200622213623-75b288015ac9 // indirect

replace github.com/old/lib => github.com/new/lib v1.5.0

replace (
	github.com/local/fork => ../fork
	github.com/pinned/only v1.1.0 => github.com/other/only v9.9.9 // another version only
)

exclude github.com/skipped/mod v1.3.0

retract v0.9.0 // published by mistake

require github.com/exact/mod v2.0.0

replace github.com/exact/mod v2.0.0 => github.com/exact/patched v2.0.1
