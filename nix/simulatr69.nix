# SimulaTR69: independent Go TR-069 CPE simulator (MIT), for the interop suite (ADR-0015).
{
  lib,
  buildGoModule,
  fetchFromGitHub,
}:
buildGoModule {
  pname = "simulatr69";
  version = "0.3.4";
  src = fetchFromGitHub {
    owner = "localhots";
    repo = "SimulaTR69";
    rev = "3f79ef8cf7ec73c14ea303adceeb447fef850012";
    hash = "sha256-v7qglEHzcNZBtQKaWEO84+oNpAEuee4k51xCsiaEjtQ=";
  };
  vendorHash = "sha256-tSTw3pKQFoRfoKMDktpcSznUst5gS+65VAadirL1a0s=";
  subPackages = ["cmd/server"];
  postInstall = "mv $out/bin/server $out/bin/simulatr69";
  doCheck = false;
  meta = {
    description = "TR-069 CPE simulator";
    homepage = "https://github.com/localhots/SimulaTR69";
    license = lib.licenses.mit;
    mainProgram = "simulatr69";
  };
}
