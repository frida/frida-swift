    public var events: Events {
        eventSource.makeStream()
    }

    public typealias Events = AsyncStream<Event>

    @frozen
    public enum Event {
        case message(Any)
    }

    private let eventSource = AsyncEventSource<Event>()

    private let onMessage: @convention(c) (OpaquePointer, OpaquePointer?, gpointer) -> Void = { _, rawMessage, userData in
        let connection = Unmanaged<SignalConnection<Service>>.fromOpaque(userData).takeUnretainedValue()
        guard let service = connection.instance else { return }

        let value: Any = rawMessage != nil ? Marshal.valueFromVariant(rawMessage!) : [String: Any]()
        service.publish(.message(value))
    }

    private func publish(_ event: Event) {
        eventSource.yield(event)
    }
