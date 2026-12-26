# Nix, which builds the guest kernel and initramfs, with main's builds from
# the falsim cache. A workspace runs no Nix daemon, so its user owns the store.
if ! command -v nix >/dev/null; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q nix-bin
fi

sudo mkdir -p /nix /etc/nix
[ "$(stat -c %u /nix/var/nix 2>/dev/null)" = "$(id -u)" ] ||
  sudo chown -R "$(id -u):$(id -g)" /nix
sudo cp .hotbed/nix.conf /etc/nix/nix.conf
nix store info
