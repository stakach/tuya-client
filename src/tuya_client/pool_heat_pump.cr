module Tuya
  # A Madimack InverELITE V4 pool heat pump, and rebadged units with the same
  # Tuya model (`f6ry00`).
  #
  # Temperatures are in degrees Celsius whichever unit the heat pump displays.
  # The older InverELITE V3 uses the same datapoints but reports the water
  # temperatures in whole degrees, so it isn't supported here.
  class PoolHeatPump
    enum Datapoint
      Power             = 101
      Mode              = 102
      ChildLock         = 103
      Setpoint          = 104
      WorkMode          = 105
      TemperatureUnit   = 106
      Fault1            = 107
      CompressorPercent = 109
      MaxSetpoint       = 110
      MinSetpoint       = 111
      OutletTemperature = 114
      AirTemperature    = 115
      Fault2            = 116
      InletTemperature  = 117
      CoolingEnabled    = 123
      PowerUsage        = 125

      def id : String
        value.to_s
      end
    end

    # Datapoints to ask for on devices that only answer explicit queries
    DATAPOINTS = Datapoint.values.map(&.value)

    enum Mode
      Auto
      Heating
      Cold
    end

    enum WorkMode
      Power
      Boost
      Silence
      Perfect
    end

    # One status reply. Values the heat pump left out are nil, apart from the
    # power, mode and setpoint, which every reply has to include.
    struct State
      FAULTS1 = %w[E1 E2 E3 E4 E5 E6 E7 E8 E9 EA EB ED P0 P1 P2 P3 P4 P5 P6 P7 P8 P9 PA F1 F2 F3 F4 F5 F6 F7]
      FAULTS2 = %w[F8 F9 Fb Fa OFF]

      getter? on : Bool
      getter mode : Mode
      getter setpoint : Float64
      getter work_mode : WorkMode?
      # The unit the heat pump displays, and takes its setpoint in
      getter? fahrenheit : Bool
      # The setpoint range for the current mode
      getter min_setpoint : Float64?
      getter max_setpoint : Float64?
      getter inlet_temperature : Float64?
      getter outlet_temperature : Float64?
      getter air_temperature : Float64?
      getter compressor_percent : Int64?
      # Electrical power in watts
      getter power_usage : Int64?
      getter? cooling_enabled : Bool?
      getter? child_lock : Bool?
      # Active fault codes, as the display shows them
      getter faults : Array(String)

      def initialize(datapoints : Datapoints)
        @fahrenheit = text(datapoints, :temperature_unit) == "f"
        @on = required(bool(datapoints, :power), :power)
        @mode = required(text(datapoints, :mode).try { |name| Mode.parse?(name) }, :mode)
        @setpoint = required(temperature(datapoints, :setpoint), :setpoint)
        @work_mode = text(datapoints, :work_mode).try { |name| WorkMode.parse?(name) }
        @min_setpoint = temperature(datapoints, :min_setpoint)
        @max_setpoint = temperature(datapoints, :max_setpoint)
        @inlet_temperature = temperature(datapoints, :inlet_temperature, scale: 10)
        @outlet_temperature = temperature(datapoints, :outlet_temperature, scale: 10)
        @air_temperature = temperature(datapoints, :air_temperature)
        @compressor_percent = integer(datapoints, :compressor_percent)
        @power_usage = integer(datapoints, :power_usage)
        @cooling_enabled = bool(datapoints, :cooling_enabled)
        @child_lock = bool(datapoints, :child_lock)
        @faults = labels(datapoints, :fault1, FAULTS1) + labels(datapoints, :fault2, FAULTS2)
      end

      # The whole degrees to send for *celsius*, in the unit of the heat pump
      def device_temperature(celsius : Number) : Int32
        (fahrenheit? ? celsius * 1.8 + 32 : celsius.to_f).round.to_i
      end

      # What the heat pump's *degrees* are in Celsius
      def celsius(degrees : Number) : Float64
        fahrenheit? ? (degrees - 32) / 1.8 : degrees.to_f
      end

      private def temperature(datapoints : Datapoints, datapoint : Datapoint, scale : Int32 = 1) : Float64?
        integer(datapoints, datapoint).try { |value| celsius(value / scale) }
      end

      private def integer(datapoints : Datapoints, datapoint : Datapoint) : Int64?
        datapoints[datapoint.id]?.try(&.as_i64?)
      end

      private def bool(datapoints : Datapoints, datapoint : Datapoint) : Bool?
        datapoints[datapoint.id]?.try(&.as_bool?)
      end

      private def text(datapoints : Datapoints, datapoint : Datapoint) : String?
        datapoints[datapoint.id]?.try(&.as_s?)
      end

      private def labels(datapoints : Datapoints, datapoint : Datapoint, names : Array(String)) : Array(String)
        bits = integer(datapoints, datapoint) || 0_i64
        names.each_with_index.select { |_, index| bits.bit(index) == 1 }.map(&.first).to_a
      end

      private def required(value : T?, datapoint : Datapoint) : T forall T
        return value unless value.nil?

        raise ProtocolError.new("Pool heat pump status has no usable #{datapoint} datapoint (#{datapoint.id})")
      end
    end

    getter client : Client

    def initialize(@client : Client)
    end

    def status : State
      State.new(@client.status)
    end

    def on=(value : Bool) : Nil
      @client[Datapoint::Power.value] = value
    end

    # Changes the mode without turning the heat pump on. It keeps a setpoint
    # for each mode, so read the status again for the one now in use.
    def mode=(mode : Mode) : Nil
      @client[Datapoint::Mode.value] = mode.to_s.downcase
    end

    # Turns the heat pump on in *mode*, in one command
    def start(mode : Mode) : Nil
      @client.write({Datapoint::Power.value => true, Datapoint::Mode.value => mode.to_s.downcase})
    end

    def work_mode=(mode : WorkMode) : Nil
      @client[Datapoint::WorkMode.value] = mode.to_s.downcase
    end

    def setpoint=(celsius : Number) : Nil
      set_setpoint(celsius)
    end

    # Sets the target water temperature for the current mode, to the nearest
    # whole degree of the unit the heat pump displays. Returns the temperature
    # it was set to. *state* has to be fresh, as it decides the unit.
    def set_setpoint(celsius : Number, state : State = status) : Float64
      degrees = state.device_temperature(celsius)
      minimum = state.min_setpoint.try { |limit| state.device_temperature(limit) }
      maximum = state.max_setpoint.try { |limit| state.device_temperature(limit) }
      if (minimum && degrees < minimum) || (maximum && degrees > maximum)
        raise ArgumentError.new("Pool heat pump setpoint must be between #{state.min_setpoint} and #{state.max_setpoint} degrees Celsius")
      end

      @client[Datapoint::Setpoint.value] = degrees
      state.celsius(degrees)
    end
  end
end
