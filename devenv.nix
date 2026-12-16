{ config, pkgs, lib, inputs ? {}, ... }:

let
  system = pkgs.stdenv.hostPlatform.system;
  mv = inputs.multiverse.multiverse.${system}.at "d5cc6833999746cffdfe0598f7bc801a57b887a9";
in
{
  imports = [ /workspace/common/main/devenv.nix ];

  packages = [
    mv.cargo
    mv.rustc
    mv.rustfmt
    mv.clippy
    mv.git
    mv.curl
    mv.jq
    mv.ripgrep
    # keyring (sync secret-service/dbus backends) build deps
    pkgs.pkg-config
    pkgs.dbus
  ];
}
