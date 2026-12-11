#if canImport(FSKit)
import FSKit

@available(macOS 15.4, *)
@main
struct BottomlessFSExtension: UnaryFileSystemExtension {
    var fileSystem: BottomlessFileSystem {
        BottomlessFileSystem()
    }
}
#else
@main
struct BottomlessFSUnsupportedPlatform {
    static func main() {
        fatalError("BottomlessFS requires macOS 27.0+ with FSKit.framework.")
    }
}
#endif
