#!/usr/bin/env bash
set -euo pipefail

# The setup action's cpanm requires Perl 5.8. Build compatible CPAN releases
# directly with the MakeMaker bundled with the hosted Perl 5.6.2 interpreter.
perl -e 'die "Expected Perl 5.6.2\n" unless $] eq "5.006002"'
build_dir=$(mktemp -d)

install_module() (
  cd "$build_dir"
  local path=$1 checksum=$2 archive=${1##*/}
  curl -fsSL --retry 3 "https://cpan.metacpan.org/authors/id/$path" -o "$archive"
  printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  perl Makefile.PL
  make -j4
  make install
)

while read -r path checksum; do
  install_module "$path" "$checksum" </dev/null
done < "$(dirname "$0")/legacy-perl-deps.txt"
