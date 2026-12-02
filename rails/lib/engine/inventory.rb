# frozen_string_literal: true

module LanGuard
  # Append-only observation log, collapsed to the latest record per device.
  #
  # Persisting every observation (rather than overwriting a row) is what makes "whether they
  # are active or not" answerable: a device gone for a week still has its history and its
  # last_seen.
  class Inventory
    attr_reader :path, :devices

    def initialize(path = nil)
      @path = path || File.join(LanGuard.app_dir, "devices.jsonl")
      @devices = {}
      load!
    end

    def load!
      @devices = {}
      return unless File.exist?(@path)

      File.foreach(@path) do |line|
        line = line.strip
        next if line.empty?

        begin
          rec = JSON.parse(line)
        rescue JSON::ParserError
          next # a torn final line from a crash must not lose the file
        end
        apply(rec)
      end
      # Deduplicate on load, not only in mark_absent: a device first seen without a MAC keeps an
      # ip: record, and once its MAC is learned it gains a second key. Both describe one machine,
      # and the stale entry surfaced as the same host listed twice.
      mac_by_ip = @devices.values.select(&:mac).to_h { |d| [d.ip, d.mac] }
      @devices.delete_if { |k, d| k.start_with?("ip:") && mac_by_ip.key?(d.ip) }
    end

    def apply(rec)
      mac = rec["mac"]
      ip = rec["ip"].to_s
      key = mac || "ip:#{ip}"
      dev = (@devices[key] ||= LanGuard::Device.new(
        ip: ip, mac: mac,
        first_seen: rec["first_seen"] || rec["seen_at"] || LanGuard.utc_now,
        last_seen: rec["seen_at"] || LanGuard.utc_now,
        state: rec["state"] || "idle", vendor: "",
        open_ports: [], risk: 0, notes: []
      ))
      dev.ip = ip unless ip.empty?
      dev.last_seen = rec["seen_at"] if rec["seen_at"]
      dev.state = rec["state"] if rec["state"]
      dev.vendor = rec["vendor"] if rec["vendor"] && !rec["vendor"].empty?
      dev.open_ports = rec["open_ports"] if rec["open_ports"]
      dev.risk = rec["risk"].to_i if rec["risk"]
      Array(rec["notes"]).each { |n| dev.notes << n unless dev.notes.include?(n) }
      dev
    end

    def observe(dev)
      rec = {
        "seen_at" => LanGuard.utc_now, "first_seen" => dev.first_seen, "ip" => dev.ip,
        "mac" => dev.mac, "state" => dev.state, "vendor" => dev.vendor,
        "open_ports" => dev.open_ports, "risk" => dev.risk, "notes" => dev.notes
      }
      apply(rec)
      begin
        FileUtils.mkdir_p(File.dirname(@path))
        File.open(@path, "a") { |f| f.puts(JSON.generate(rec)) }
      rescue SystemCallError
        nil # a full disk must not abort a scan that already succeeded
      end
    end

    # Flip devices NOT observed this scan to gone, preserving last_seen, and PERSIST it.
    #
    # Without the seen-set this flips every device - including the gateway that just answered.
    # Without persisting, the change lives only in memory and a reload resurrects the device.
    def mark_absent(seen_keys)
      # A device first seen without a MAC gets a different key once its MAC is learned, and both
      # records then describe one machine - the stale one showed up as a phantom 'gone' entry
      # for this very host. Drop the IP-keyed record when a MAC-keyed one exists.
      mac_by_ip = @devices.values.select(&:mac).to_h { |d| [d.ip, d.mac] }
      @devices.delete_if { |k, d| k.start_with?("ip:") && mac_by_ip.key?(d.ip) }

      changed = @devices.reject { |k, _| seen_keys.include?(k) }
                       .select { |_, d| %w[active idle].include?(d.state) }
      changed.each { |_, d| d.state = "gone" }
      return [] if changed.empty?

      begin
        FileUtils.mkdir_p(File.dirname(@path))
        File.open(@path, "a") do |f|
          changed.each_value do |dev|
            # Written with the device's EXISTING last_seen: the point of 'gone' is that
            # nothing was heard from it.
            f.puts(JSON.generate(
                     "seen_at" => dev.last_seen, "first_seen" => dev.first_seen,
                     "ip" => dev.ip, "mac" => dev.mac, "state" => "gone",
                     "vendor" => dev.vendor, "open_ports" => dev.open_ports,
                     "risk" => dev.risk, "notes" => dev.notes
                   ))
          end
        end
      rescue SystemCallError
        nil
      end
      changed.values
    end

    def all
      @devices.values.sort_by { |d| [d.state == "gone" ? 1 : 0, d.ip.split(".").map(&:to_i)] }
    end

    def counts
      all.group_by(&:state).transform_values(&:size)
    end
  end
end
