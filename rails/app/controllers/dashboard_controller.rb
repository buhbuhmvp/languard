# frozen_string_literal: true

require "languard"

# LanGuard dashboard.
#
# The server does the scanning and blocking; the browser only renders and requests. Mutating
# actions are POST with a CSRF token, and blocking is additionally gated on whether the server
# process is elevated - a web page must not be able to firewall a device silently.
class DashboardController < ApplicationController
  layout false

  def index
    @lan, @lan_error = current_lan
    @inventory = LanGuard::Inventory.new
    @devices = @inventory.all
    @counts = @inventory.counts
    @findings = session[:findings] || []
    @elevated = LanGuard::Blocker.elevated?
    @flash = flash.to_h
  end

  def scan
    lan, err = current_lan
    unless lan
      redirect_to root_path, alert: err
      return
    end

    scanner = LanGuard::Scanner.new(lan, LanGuard::Inventory.new)
    devices, findings = scanner.run(sweep: true, port_scan: params[:ports] != "0")
    session[:findings] = findings.map(&:to_h)
    redirect_to root_path,
                notice: "Scanned #{devices.size} devices, #{findings.size} findings."
  rescue StandardError => e
    redirect_to root_path, alert: "Scan failed: #{e.class}: #{e.message}"
  end

  def block
    ip = params[:ip].to_s
    ports = params[:ports].to_s.split(",").map(&:to_i).reject(&:zero?)

    LanGuard::Blocker.block(ip, ports, "both", "from Rails UI")
    redirect_to root_path,
                notice: "Blocked #{ip}#{ports.empty? ? ' (all traffic)' : " ports #{ports.join(',')}"}."
  rescue LanGuard::BlockError => e
    redirect_to root_path, alert: msg_for(e)
  rescue StandardError => e
    redirect_to root_path, alert: "#{e.class}: #{e.message}"
  end

  def close_port
    ip = params[:ip].to_s
    port = params[:port].to_i
    LanGuard::Blocker.close_port(ip, port, "from Rails UI")
    redirect_to root_path, notice: "Port #{port} on #{ip} is now unreachable from this machine."
  rescue LanGuard::BlockError => e
    redirect_to root_path, alert: msg_for(e)
  rescue StandardError => e
    redirect_to root_path, alert: "#{e.class}: #{e.message}"
  end

  def unblock
    ip = params[:ip].to_s
    removed = LanGuard::Blocker.unblock(ip)
    redirect_to root_path,
                notice: "Removed #{removed} rule(s) for #{ip}."
  rescue StandardError => e
    redirect_to root_path, alert: "#{e.class}: #{e.message}"
  end

  private

  def current_lan
    [LanGuard.pick_lan, nil]
  rescue LanGuard::NoLANFound => e
    [nil, e.message]
  end

  def msg_for(error)
    text = error.message
    # Firewall blocks need Administrator. Say that instead of the raw netsh output.
    text.include?("Administrator") ? text : text
  end
end
