// Compile separately, then link into the same executable. The consumer
// uses indirect key path IDs backed by local rebases in __got.
import SwiftUI

private struct Choice: EnvironmentKey {
    static var defaultValue: String { "Default menu setting" }
}

extension EnvironmentValues {
    public var menuChoice: String {
        get { self[Choice.self] }
        set { self[Choice.self] = newValue }
    }
    public var menuChoiceCount: Int { menuChoice.count }
}
