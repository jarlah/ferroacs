# BBF OB-USP-Agent: the reference USP agent (BSD-3-Clause), for the interop suite (ADR-0015).
{
  lib,
  stdenv,
  fetchFromGitHub,
  autoreconfHook,
  pkg-config,
  openssl,
  sqlite,
  zlib,
  curl,
  mosquitto,
  libwebsockets,
}:
stdenv.mkDerivation {
  pname = "obuspa";
  version = "unstable-2026-11";
  src = fetchFromGitHub {
    owner = "BroadbandForum";
    repo = "obuspa";
    rev = "59028beba21471d19bd3842ef2632ceb6ca8c7fc";
    hash = "sha256-SWKlpGTHWr7twneBlUvWrIkSWmveCkuNtPxWYEu27t0=";
  };
  nativeBuildInputs = [autoreconfHook pkg-config];
  buildInputs = [openssl sqlite zlib curl mosquitto libwebsockets];
  # Only the MTPs the interop suite uses; STOMP/CoAP need no extra libraries but are not tested.
  configureFlags = ["--disable-stomp" "--disable-coap" "--disable-bulkdata"];
  # Upstream builds with -Werror; newer GCC flags an unused variable in examples/test_uds.
  env.NIX_CFLAGS_COMPILE = "-Wno-error=unused-but-set-variable";
  enableParallelBuilding = true;
  meta = {
    description = "Broadband Forum reference USP (TR-369) agent";
    homepage = "https://github.com/BroadbandForum/obuspa";
    license = lib.licenses.bsd3;
    mainProgram = "obuspa";
    platforms = lib.platforms.linux;
  };
}
