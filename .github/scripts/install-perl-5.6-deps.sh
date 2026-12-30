#!/usr/bin/env bash
set -euo pipefail

# The setup action's cpanm requires Perl 5.8. Build compatible CPAN releases
# directly with the MakeMaker bundled with the hosted Perl 5.6.2 interpreter.
perl -e 'die "Expected Perl 5.6.2\n" unless $] eq "5.006002"'
build_dir=$(mktemp -d)
cd "$build_dir"

install_module() (
  local path=$1 checksum=$2 archive=${1##*/}
  curl -fsSL --retry 3 "https://cpan.metacpan.org/authors/id/$path" -o "$archive"
  printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  perl Makefile.PL
  make -j4
  make install
)

install_module P/PE/PEVANS/Scalar-List-Utils-1.71.tar.gz 62e4fb2e1d9d34de013a024804273c22a0dcc95bb47f8e0a7109a4027ea6eda6
install_module X/XS/XSAWYERX/Carp-1.50.tar.gz f5273b4e1a6d51b22996c48cb3a3cbc72fd456c4038f5c20b127e2d4bcbcebd9
install_module T/TO/TODDR/Exporter-5.79.tar.gz 229459746e6933aabad983aafee125a9fad492db49af2887509eb4311287d7a2
install_module A/AT/ATOOMIC/Time-HiRes-1.9764.tar.gz 9841be5587bfb7cd1f2fe267b5e5ac04ce25e79d5cc77e5ef9a9c5abd101d7b1
install_module M/MS/MSCHWERN/Test-Simple-0.98.tar.gz 2fb203e2cb75e72c6f70af71c6b01998f2c0ec2afba6c38cc5053c6107cd12a8
install_module I/IS/ISHIGAKI/JSON-4.02.tar.gz 444a88755a89ffa2a5424ab4ed1d11dca61808ebef57e81243424619a9e8627c
install_module P/PM/PMQS/Compress-Raw-Zlib-2.222.tar.gz 1dfd7d511a655627c81815d30d3babc28fa5b88455ff03f8b04099dcb51286b8
install_module M/MI/MIK/CryptX-0.093.tar.gz 492e488e8536685ca2541c80c4ede03eb02388546df1c85b7895aea13efcbe56
