{
  description = "front: a host's :443 and :80 (front.wasm) and colin's login (login.wasm), as packages (README)";

  # nixpkgs as field-node's flake.lock pins it, so binaryen, which the bundler's wasm-merge composes
  # the packages with, is the same one field-node's are built with
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      # the bundler: theater-repl's linux release binary (statically linked), the version WISP
      # names, by its published sha256; CI checks the same pin (.github/workflows/tests.yml)
      wisp = pkgs.runCommand "theater-repl-v0.1.88" { } ''
        mkdir -p $out/bin
        cp ${pkgs.fetchurl {
          url = "https://github.com/colinrozzi/wisp/releases/download/v0.1.88/theater-repl-linux-x86_64";
          sha256 = "75ccf2b03651cdf140f00e7f88998fd2ddf19b564e4fd641936c6184644e1612";
        }} $out/bin/theater-repl
        chmod +x $out/bin/theater-repl
      '';
      # front.wasm and login.wasm, by bin/build, from the two sources and package/ only; with the
      # manifest templates they were bundled against, and their sha256s
      front = pkgs.runCommand "front" { nativeBuildInputs = [ pkgs.binaryen ]; } ''
        export HOME=$TMPDIR
        mkdir src; cp -r ${./bin} src/bin; cp -r ${./package} src/package
        cp ${./front.wisp} src/front.wisp; cp ${./login.wisp} src/login.wisp; chmod -R u+w src
        mkdir -p $out
        THEATER_REPL=${wisp}/bin/theater-repl bash src/bin/build $out
        cp src/package/front.toml $out/front.toml
        cp src/package/login.toml $out/login.toml
        (cd $out && sha256sum front.wasm > front.wasm.sha256 && sha256sum login.wasm > login.wasm.sha256)
      '';
    in
    {
      packages.${system} = {
        inherit front wisp;
        default = front;
      };
      # the tools the tests run with: the pinned bundler and daemon, binaryen, openssl for the test
      # certificate, python3 for the clients and stubs
      devShells.${system}.default = pkgs.mkShell {
        packages = [ wisp pkgs.binaryen pkgs.openssl pkgs.python3 ];
      };
    };
}
