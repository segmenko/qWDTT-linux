{
  description = "qWDTT CLI - VPN client через TURN-серверы VK (единый бинарник, self-reexec)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      # Проект Linux-only: netlink, nftables, TUN.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = nixpkgs.lib.genAttrs systems;

      qwdttOverlay = final: prev: {
        qwdtt = final.callPackage
          ({ buildGoModule, lib }:
            buildGoModule {
              pname = "qwdtt";
              version = "1.5.1";

              # Ядро VPN (go_client) входит в этот же бинарник
              # (internal/goclient, self-reexec) — отдельного артефакта нет.
              src = ./.;

              # Зависимости закоммичены в vendor/, сборка идёт по ним.
              vendorHash = null;

              subPackages = [ "cmd/qwdtt" ];
              ldflags = [ "-s" "-w" ];

              meta = with lib; {
                description = "CLI VPN-клиент через TURN-серверы (WireGuard TUN, Raw TUN, SOCKS5)";
                license = licenses.gpl3;
                platforms = platforms.linux;
                maintainers = [ ];
              };
            })
          { };
      };

    in
    {
      overlays.default = qwdttOverlay;

      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        rec {
          qwdtt = (qwdttOverlay pkgs pkgs).qwdtt;
          default = qwdtt;
        });

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            buildInputs = with pkgs; [
              go
            ];
          };
        });

      nixosModules = {
        qwdtt = ./modules/nixos;
        default = self.nixosModules.qwdtt;
      };
    };
}
