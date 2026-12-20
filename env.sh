# Source this file to use the project-local toolchain and Go caches:
#   source ./env.sh
_ADMIN_API_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${_ADMIN_API_ROOT}/.tools/bin:${PATH}"
export GOPATH="${_ADMIN_API_ROOT}/.tools/gopath"
export GOMODCACHE="${_ADMIN_API_ROOT}/.tools/gopath/pkg/mod"
export GOCACHE="${_ADMIN_API_ROOT}/.tools/gocache"
export GOBIN="${_ADMIN_API_ROOT}/.tools/bin"
unset _ADMIN_API_ROOT
