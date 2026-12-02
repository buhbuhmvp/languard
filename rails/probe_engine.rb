$LOAD_PATH.unshift(File.expand_path("lib", __dir__))
require "languard"

lan = LanGuard.pick_lan
puts "  LAN: #{lan.address}/#{lan.prefix} gateway=#{lan.gateway}"
puts "  adapter: #{lan.description}"
puts "  virtual? #{lan.is_virtual}"

inv = LanGuard::Inventory.new
sc = LanGuard::Scanner.new(lan, inv)
devices, findings = sc.run(sweep: false, port_scan: false)

puts "  devices: #{devices.size}   findings: #{findings.size}"
devices.first(8).each do |d|
  state = d.state.ljust(7)
  ip = d.ip.ljust(15)
  mac = (d.mac || "-").ljust(18)
  vendor = (d.vendor.to_s.empty? ? "-" : d.vendor).ljust(22)
  puts "    #{state} #{ip} #{mac} #{vendor}"
end
puts
# JSON so the parity harness can compare this port against the others.
require "json"
puts "counts: #{JSON.generate(inv.counts)}"
