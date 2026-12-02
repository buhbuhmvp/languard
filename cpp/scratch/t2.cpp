#include "../src/languard.hpp"
#include <cstdio>
using namespace languard;
int main(){
  Inventory inv("scratch/test.jsonl");
  Device d; d.ip="10.0.0.5"; d.mac="aa:bb:cc:00:00:01"; d.state="active";
  d.first_seen=utc_now(); d.last_seen=utc_now(); d.vendor="Test";
  inv.observe(d);
  std::printf("after observe: devices=%zu\n", inv.devices.size());
  auto list = inv.all();
  std::printf("all()=%zu\n", list.size());
  std::set<std::string> keys{d.key()};
  auto gone = inv.mark_absent(keys);
  std::printf("mark_absent changed=%zu state=%s\n", gone.size(),
              inv.devices[d.key()].state.c_str());
  return 0;
}
