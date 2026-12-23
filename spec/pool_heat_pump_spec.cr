require "./spec_helper"

private LOCAL_KEY = "0123456789abcdef"

# A reply captured from an InverELITE V4 while heating
# https://github.com/Korkuttum/tuya_heat_pump/issues/103
private HEATING = <<-JSON
  {"101":true,"102":"heating","103":false,"104":30,"105":"perfect","106":"c","107":0,"108":-22,
  "109":80,"110":40,"111":18,"112":6,"113":62,"114":255,"115":18,"116":0,"117":240,"118":13,"119":28,"120":40,
  "121":350,"122":true,"123":true,"124":"oc_1","125":1704}
  JSON

private def state(json : String = HEATING, **changes) : Tuya::PoolHeatPump::State
  datapoints = JSON.parse(json).as_h
  changes.each { |id, value| datapoints[id.to_s.lchop("dp")] = JSON.parse(value.to_json) }
  Tuya::PoolHeatPump::State.new(datapoints)
end

# Answers status queries with *status*, yielding a pump and the writes it got
private def with_pump(status : String, & : Tuya::PoolHeatPump, Array(JSON::Any) ->)
  key = LOCAL_KEY.to_slice
  writes = [] of JSON::Any
  server = TCPServer.new("127.0.0.1", 0)
  spawn do
    socket = server.accept
    loop do
      request = Tuya::Frame.read(socket, Tuya::FrameFormat::CRC, key)
      reply = IO::Memory.new
      reply.write_bytes(0_u32, IO::ByteFormat::BigEndian)
      if request.command == 10
        reply.write(Tuya::Crypto.ecb(%({"dps":#{status}}).to_slice, key, encrypt: true))
      else
        writes << JSON.parse(String.new(Tuya::Crypto.ecb(request.payload[15..], key, encrypt: false)))["dps"]
      end
      socket.write(Tuya::Frame.new(request.sequence, request.command, reply.to_slice).encode(Tuya::FrameFormat::CRC, key))
    end
  rescue IO::Error
    # the client hung up
  end
  client = Tuya::Client.new("127.0.0.1", "device-id", LOCAL_KEY, port: server.local_address.port, timeout: 1.second)
  yield Tuya::PoolHeatPump.new(client), writes
ensure
  client.try(&.close)
  server.try(&.close)
end

describe Tuya::PoolHeatPump do
  it "decodes a captured status" do
    current = state
    current.on?.should be_true
    current.mode.heating?.should be_true
    current.work_mode.should eq(Tuya::PoolHeatPump::WorkMode::Perfect)
    current.setpoint.should eq(30.0)
    current.min_setpoint.should eq(18.0)
    current.max_setpoint.should eq(40.0)
    current.inlet_temperature.should eq(24.0)
    current.outlet_temperature.should eq(25.5)
    current.air_temperature.should eq(18.0)
    current.compressor_percent.should eq(80)
    current.power_usage.should eq(1704)
    current.cooling_enabled?.should be_true
    current.child_lock?.should be_false
    current.faults.should be_empty
  end

  it "names the active faults" do
    state(dp107: 0b1000000000101, dp116: 1).faults.should eq(%w[E1 E3 P0 F8])
  end

  it "converts a heat pump that displays Fahrenheit" do
    current = state(dp104: 86, dp106: "f", dp110: 104, dp111: 64, dp117: 770)
    current.setpoint.should be_close(30.0, 0.001)
    current.max_setpoint.should_not(be_nil).should be_close(40.0, 0.001)
    current.inlet_temperature.should_not(be_nil).should be_close(25.0, 0.001)
    current.device_temperature(28).should eq(82)
  end

  it "leaves optional values nil and rejects a status without the essentials" do
    current = Tuya::PoolHeatPump::State.new(JSON.parse(%({"101":false,"102":"cold","104":26})).as_h)
    current.on?.should be_false
    current.inlet_temperature.should be_nil
    current.max_setpoint.should be_nil

    expect_raises(Tuya::ProtocolError, "Mode datapoint (102)") do
      Tuya::PoolHeatPump::State.new(JSON.parse(%({"101":false,"104":26})).as_h)
    end
  end

  it "writes the power, modes and setpoint" do
    with_pump(HEATING) do |pump, writes|
      pump.start(:cold)
      pump.on = false
      pump.mode = :heating
      pump.work_mode = :silence
      pump.set_setpoint(28.4).should eq(28.0)
      writes.map(&.to_json).should eq([
        %({"101":true,"102":"cold"}), %({"101":false}), %({"102":"heating"}), %({"105":"silence"}), %({"104":28}),
      ])
    end
  end

  it "sends the setpoint in Fahrenheit when that is what the heat pump displays" do
    status = HEATING.sub(%("106":"c"), %("106":"f")).sub(%("110":40,"111":18), %("110":104,"111":64))
    with_pump(status) do |pump, writes|
      pump.setpoint = 28
      writes.map(&.to_json).should eq([%({"104":82})])
    end
  end

  it "refuses a setpoint outside the limits of the current mode" do
    with_pump(HEATING) do |pump, writes|
      expect_raises(ArgumentError, "between 18.0 and 40.0") { pump.setpoint = 41 }
      expect_raises(ArgumentError, "between 18.0 and 40.0") { pump.setpoint = 17 }
      writes.should be_empty
    end
  end
end
