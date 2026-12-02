#include "../src/languard.hpp"
#include <cstdio>
using namespace languard;
int main(){
  auto arp = read_arp_table();
  std::printf("arp entries: %zu\n", arp.size());
  for (size_t i=0;i<arp.size() && i<4;++i) std::printf("  %s %s\n", arp[i].ip.c_str(), arp[i].mac.c_str());
  auto lan = pick_lan();
  std::printf("lan: %s gw=%s\n", lan.network().c_str(), lan.gateway?lan.gateway->c_str():"-");
  return 0;
}
