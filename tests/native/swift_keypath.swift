import Darwin

final class Model {
    private var stored: Double = 0
    var value: Double {
        get { stored + 1 }
        set { stored = newValue - 1 }
    }
    private var text: String = ""
    var title: String {
        get { text }
        set { text = newValue }
    }
}
@inline(never)
func exercise<V: Equatable>(_ object: Model, _ path: ReferenceWritableKeyPath<Model, V>, _ a: V, _ b: V) {
    for i in 0..<1500 {
        let v = i & 1 == 0 ? a : b
        object[keyPath: path] = v
        guard object[keyPath: path] == v else { exit(1) }
    }
}

// Keep both getters indirect. The native key path supplies the result
// buffer in rax, which the callback has to forward to guest x8.
@main struct CheckKeyPaths {
    static func main() {
        let model = Model()
        var old = rusage(), new = rusage()
        getrusage(RUSAGE_SELF, &old)
        exercise(model, \.value, 9.25, -3.75)
        exercise(model, \.title, "a long reference string", "and another reference string")
        getrusage(RUSAGE_SELF, &new)
        guard model.value == -3.75 && model.title == "and another reference string" else { exit(2) }
        print("key path writes and reads", 3000, "faults", new.ru_minflt - old.ru_minflt)
        #if CHECK_BOUND_WITNESSES
        guard new.ru_minflt - old.ru_minflt < 1000 else { exit(4) }
        #endif
    }
}
