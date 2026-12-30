import Foundation

/// Parsed mount/activate options supplied via `FSTaskOptions`.
public struct ActivatedVolumeOptions: Equatable, Sendable {
    public var volumeName: String?
    public var bootstrapId: String?
    public var bootstrapNonce: String?
    public var appGroupId: String?
    public var keychainAccessGroup: String?
    public var configPath: String?
    public var configURL: URL?
    public var remoteDirOverride: String?
    public var remoteURL: URL?
    public var mountpoint: String?
    public var readOnly: Bool
    public var noXattr: Bool

    public init(
        volumeName: String? = nil,
        bootstrapId: String? = nil,
        bootstrapNonce: String? = nil,
        appGroupId: String? = nil,
        keychainAccessGroup: String? = nil,
        configPath: String? = nil,
        configURL: URL? = nil,
        remoteDirOverride: String? = nil,
        remoteURL: URL? = nil,
        mountpoint: String? = nil,
        readOnly: Bool = false,
        noXattr: Bool = false
    ) {
        self.volumeName = volumeName
        self.bootstrapId = bootstrapId
        self.bootstrapNonce = bootstrapNonce
        self.appGroupId = appGroupId
        self.keychainAccessGroup = keychainAccessGroup
        self.configPath = configPath
        self.configURL = configURL
        self.remoteDirOverride = remoteDirOverride
        self.remoteURL = remoteURL
        self.mountpoint = mountpoint
        self.readOnly = readOnly
        self.noXattr = noXattr
    }
}

/// Parses `FSTaskOptions.taskOptions` supporting both comma-separated `-o k=v,...`
/// and standalone `-v/-b/-n/-g/-k/-c/-r/-m/--rdonly` flags, plus optional security-scoped
/// URLs from `FSTaskOptions.url(forOption:)`.
public enum ActivateOptionsParser {
    public static func parse(
        taskOptions: [String],
        urlForOption: ((String) -> URL?)? = nil
    ) -> ActivatedVolumeOptions {
        var result = ActivatedVolumeOptions()
        var index = 0

        while index < taskOptions.count {
            let arg = taskOptions[index]
            switch arg {
            case "-o":
                if index + 1 < taskOptions.count {
                    parseCommaSeparated(taskOptions[index + 1], into: &result)
                    index += 2
                } else {
                    index += 1
                }
            case "-v":
                if index + 1 < taskOptions.count {
                    result.volumeName = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-b":
                if index + 1 < taskOptions.count {
                    result.bootstrapId = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-n":
                if index + 1 < taskOptions.count {
                    result.bootstrapNonce = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-g":
                if index + 1 < taskOptions.count {
                    result.appGroupId = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-k":
                if index + 1 < taskOptions.count {
                    result.keychainAccessGroup = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-c":
                if index + 1 < taskOptions.count {
                    result.configPath = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-r":
                if index + 1 < taskOptions.count {
                    result.remoteDirOverride = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "-m":
                if index + 1 < taskOptions.count {
                    result.mountpoint = nonEmpty(taskOptions[index + 1])
                    index += 2
                } else {
                    index += 1
                }
            case "--rdonly", "-ro", "--read-only":
                result.readOnly = true
                index += 1
            case "--noxattr":
                result.noXattr = true
                index += 1
            default:
                if arg.hasPrefix("-o") && arg.count > 2 {
                    parseCommaSeparated(String(arg.dropFirst(2)), into: &result)
                } else if arg.hasPrefix("-v") && arg.count > 2 {
                    result.volumeName = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-b") && arg.count > 2 {
                    result.bootstrapId = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-n") && arg.count > 2 {
                    result.bootstrapNonce = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-g") && arg.count > 2 {
                    result.appGroupId = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-k") && arg.count > 2 {
                    result.keychainAccessGroup = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-c") && arg.count > 2 {
                    result.configPath = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-r") && arg.count > 2 {
                    result.remoteDirOverride = nonEmpty(String(arg.dropFirst(2)))
                } else if arg.hasPrefix("-m") && arg.count > 2 {
                    result.mountpoint = nonEmpty(String(arg.dropFirst(2)))
                }
                index += 1
            }
        }

        if let provider = urlForOption {
            if let configURL = provider("c") {
                result.configURL = configURL
                result.configPath = configURL.path
            }
            if let remoteURL = provider("r") {
                result.remoteURL = remoteURL
                result.remoteDirOverride = remoteURL.path
            }
        }

        return result
    }

    private static func parseCommaSeparated(
        _ raw: String,
        into result: inout ActivatedVolumeOptions
    ) {
        for token in raw.split(separator: ",", omittingEmptySubsequences: true) {
            if let eq = token.firstIndex(of: "=") {
                let key = String(token[..<eq])
                let value = String(token[token.index(after: eq)...])
                switch key {
                case "v", "volume":
                    result.volumeName = nonEmpty(value)
                case "b", "bootstrap":
                    result.bootstrapId = nonEmpty(value)
                case "n", "nonce":
                    result.bootstrapNonce = nonEmpty(value)
                case "g", "group":
                    result.appGroupId = nonEmpty(value)
                case "k", "keychain":
                    result.keychainAccessGroup = nonEmpty(value)
                case "c", "config":
                    result.configPath = nonEmpty(value)
                case "r", "remote":
                    result.remoteDirOverride = nonEmpty(value)
                case "m", "mountpoint":
                    result.mountpoint = nonEmpty(value)
                case "rdonly", "ro", "readonly":
                    result.readOnly = (value != "0" && value.lowercased() != "false")
                case "noxattr":
                    result.noXattr = (value != "0" && value.lowercased() != "false")
                default:
                    break
                }
            } else {
                let flag = String(token)
                if flag == "rdonly" || flag == "ro" || flag == "readonly" {
                    result.readOnly = true
                } else if flag == "noxattr" {
                    result.noXattr = true
                }
            }
        }
    }

    private static func nonEmpty(_ value: String) -> String? {
        value.isEmpty ? nil : value
    }
}
