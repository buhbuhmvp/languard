#include "../src/languard.hpp"
#include <cstdio>
#include <chrono>
using namespace languard;
int main(){
  auto t0=std::chrono::steady_clock::now();
  bool a = icmp_alive("192.168.12.1", 400);
  auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-t0).count();
  std::printf("gateway icmp: %d in %lldms\n", (int)a, (long long)ms);
  t0=std::chrono::steady_clock::now();
  bool b = icmp_alive("192.168.12.200", 400);  // likely absent
  ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-t0).count();
  std::printf("absent icmp: %d in %lldms\n", (int)b, (long long)ms);
  return 0;
}
