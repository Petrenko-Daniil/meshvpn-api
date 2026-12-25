# Optionally source this file to use and install tools in .tools/bin:
#   source ./env.sh
_ADMIN_API_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${_ADMIN_API_ROOT}/.tools/bin:${PATH}"
export GOBIN="${_ADMIN_API_ROOT}/.tools/bin"
unset _ADMIN_API_ROOT
