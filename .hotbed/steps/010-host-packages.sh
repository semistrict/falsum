# What the tests run on the host: cpio, mkfs.erofs and musl-gcc.
missing() {
  for tool in cpio mkfs.erofs musl-gcc; do
    command -v "$tool" >/dev/null || return 0
  done
  return 1
}

if missing; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q cpio erofs-utils musl-tools
fi
