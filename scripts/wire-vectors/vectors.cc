// Cross-checks fixtures/wire.json against upstream C++ protobuf (libprotobuf).
// Built and run by scripts/check-cpp-wire-vectors.sh: `et` is the upstream
// master proto, `etold` the same proto at et-v7.1.1 (before #934 and #936).
// Prints `key hex` lines for the vectors C++ produces itself; asserts that
// old and new C++ peers parse each other's bytes and et.rs's own bytes.
#include "new/ET.pb.h"
#include "new/ETerminal.pb.h"
#include "old/ETold.pb.h"
#include "old/ETerminalold.pb.h"
#include <cassert>
#include <cctype>
#include <cstdio>
#include <string>

static std::string hex(const std::string& s) {
  static const char* d = "0123456789abcdef";
  std::string o;
  for (unsigned char c : s) { o += d[c >> 4]; o += d[c & 15]; }
  return o;
}
static bool is_hex(const std::string& h) {
  if (h.empty() || h.size() % 2) return false;
  for (char ch : h)
    if (!isxdigit(static_cast<unsigned char>(ch))) return false;
  return true;
}
static std::string unhex(const std::string& h) {
  std::string o;
  for (size_t k = 0; k + 1 < h.size(); k += 2) o += char(std::stoi(h.substr(k, 2), nullptr, 16));
  return o;
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED: %s (line %d)\n", #x, __LINE__); return 1; } } while (0)

int main(int argc, char** argv) {
  CHECK(argc == 3);  // argv[1]: etrs TerminalUserInfo, argv[2]: etrs InitialPayload with flowcontrol+x11
  CHECK(is_hex(argv[1]));
  CHECK(is_hex(argv[2]));
  // #936: ConnectRequest.clientSoftware = 5, ConnectResponse.serverSoftware = 7.
  et::ConnectRequest r; r.set_clientid("client-1"); r.set_version(6); r.set_supportschallenge(true); r.set_clientsoftware("et/7.1.1");
  std::string req; r.SerializeToString(&req);
  et::ConnectResponse c; c.set_serversoftware("et/7.1.1"); c.set_authchallenge(std::string(4, '\x5a'));
  std::string chal; c.SerializeToString(&chal);
  et::ConnectResponse n; n.set_status(et::NEW_CLIENT); n.set_serversoftware("et.rs/0.0.47");
  std::string nc; n.SerializeToString(&nc);
  etold::ConnectRequest oreq; CHECK(oreq.ParseFromString(req)); CHECK(oreq.clientid() == "client-1"); CHECK(oreq.version() == 6); CHECK(oreq.supportschallenge());
  etold::ConnectResponse ochal; CHECK(ochal.ParseFromString(chal)); CHECK(ochal.authchallenge() == std::string(4, '\x5a'));
  etold::ConnectResponse onc; CHECK(onc.ParseFromString(nc)); CHECK(onc.status() == etold::NEW_CLIENT);
  et::ConnectRequest legacy; CHECK(legacy.ParseFromString(std::string("\x0a\x08" "client-1" "\x10\x06", 12))); CHECK(!legacy.has_clientsoftware());
  // A pre-#936 response (old schema) parses with the new schema, serverSoftware unset.
  etold::ConnectResponse oldresp; oldresp.set_status(etold::NEW_CLIENT); oldresp.set_authchallenge(std::string(4, '\x5a'));
  std::string oldbytes; oldresp.SerializeToString(&oldbytes);
  et::ConnectResponse legacyresp; CHECK(legacyresp.ParseFromString(oldbytes)); CHECK(legacyresp.status() == et::NEW_CLIENT);
  CHECK(legacyresp.authchallenge() == std::string(4, '\x5a')); CHECK(!legacyresp.has_serversoftware());

  // #934: TerminalUserInfo.supports_socket_connect = 9, TERMINAL_SOCKET_CONNECT = 13.
  static_assert(et::TERMINAL_SOCKET_CONNECT == 13, "upstream tag");
  et::TerminalUserInfo tui; tui.set_id("aaaaaaaaaaaaaaaa"); tui.set_passkey("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef");
  tui.set_uid(1000); tui.set_gid(1000); tui.set_supports_socket_connect(true);
  std::string reg; tui.SerializeToString(&reg);
  et::TerminalUserInfo only; only.set_supports_socket_connect(true);
  std::string cap; only.SerializeToString(&cap);
  etold::TerminalUserInfo old; CHECK(old.ParseFromString(reg)); CHECK(old.id() == "aaaaaaaaaaaaaaaa"); CHECK(old.uid() == 1000); CHECK(old.gid() == 1000);
  std::string etrs = unhex(argv[1]);
  et::TerminalUserInfo fromrs; CHECK(fromrs.ParseFromString(etrs)); CHECK(fromrs.supports_socket_connect()); CHECK(fromrs.fd() == -6); CHECK(fromrs.passkey() == "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef");
  etold::TerminalUserInfo oldrs; CHECK(oldrs.ParseFromString(etrs)); CHECK(oldrs.fd() == -6);
  etold::TerminalUserInfo plain; plain.set_id("aaaaaaaaaaaaaaaa"); std::string pb; plain.SerializeToString(&pb);
  et::TerminalUserInfo legacytui; CHECK(legacytui.ParseFromString(pb)); CHECK(!legacytui.has_supports_socket_connect());
  std::string type(1, char(et::TERMINAL_SOCKET_CONNECT));

  // #935: X11ForwardRequest, InitialPayload.x11 = 9, InitialResponse.x11_ready = 2.
  et::InitialPayload x11p;
  auto* x11 = x11p.mutable_x11();
  x11->set_destination(std::string("et-x11:") + std::string(32, 'a'));
  x11->set_cookie("0123456789abcdef");
  x11->set_screen(2);
  std::string x11bytes; x11p.SerializeToString(&x11bytes);
  etold::InitialPayload oldx11; CHECK(oldx11.ParseFromString(x11bytes));
  et::InitialResponse x11r; x11r.set_x11_ready(true);
  std::string x11rbytes; x11r.SerializeToString(&x11rbytes);
  etold::InitialResponse oldx11r; CHECK(oldx11r.ParseFromString(x11rbytes));
  std::string etrs_x11 = unhex(argv[2]);
  et::InitialPayload fromrs_x11; CHECK(fromrs_x11.ParseFromString(etrs_x11));
  CHECK(fromrs_x11.has_x11());
  CHECK(fromrs_x11.x11().destination() == std::string("et-x11:") + std::string(32, 'a'));
  CHECK(fromrs_x11.x11().cookie() == "0123456789abcdef");
  CHECK(fromrs_x11.x11().screen() == 2);
  etold::InitialPayload oldrs_x11; CHECK(oldrs_x11.ParseFromString(etrs_x11));

  printf("proto_connectrequest_clientsoftware %s\n", hex(req).c_str());
  printf("proto_connectresponse_challenge_serversoftware %s\n", hex(chal).c_str());
  printf("proto_connectresponse_newclient_serversoftware %s\n", hex(nc).c_str());
  printf("proto_terminaluserinfo_socket_connect %s\n", hex(reg).c_str());
  printf("proto_terminaluserinfo_supports_socket_connect %s\n", hex(cap).c_str());
  printf("router_terminal_socket_connect %s\n", hex(type).c_str());
  printf("proto_initialpayload_x11 %s\n", hex(x11bytes).c_str());
  printf("proto_initialresponse_x11_ready %s\n", hex(x11rbytes).c_str());
  return 0;
}
