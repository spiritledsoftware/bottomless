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
    private static var valueOptions: [String: WritableKeyPath<ActivatedVolumeOptions, String?>] {
        [
            "v": \.volumeName, "volume": \.volumeName,
            "b": \.bootstrapId, "bootstrap": \.bootstrapId,
            "n": \.bootstrapNonce, "nonce": \.bootstrapNonce,
            "g": \.appGroupId, "group": \.appGroupId,
            "k": \.keychainAccessGroup, "keychain": \.keychainAccessGroup,
            "c": \.configPath, "config": \.configPath,
            "r": \.remoteDirOverride, "remote": \.remoteDirOverride,
            "m": \.mountpoint, "mountpoint": \.mountpoint,
        ]
    }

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
            case "--rdonly", "-ro", "--read-only":
                result.readOnly = true
                index += 1
            case "--noxattr":
                result.noXattr = true
                index += 1
            default:
                let body = arg.hasPrefix("-") ? arg.dropFirst() : ""
                if let key = body.first {
                    let tail = String(body.dropFirst())
                    if tail.isEmpty {
                        if let path = Self.valueOptions[String(key)],
                           index + 1 < taskOptions.count
                        {
                            result[keyPath: path] = nonEmpty(taskOptions[index + 1])
                            index += 2
                            continue
                        }
                    } else if key == "o" {
                        parseCommaSeparated(tail, into: &result)
                    } else if let path = Self.valueOptions[String(key)] {
                        result[keyPath: path] = nonEmpty(tail)
                    }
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
                if let path = valueOptions[key] {
                    result[keyPath: path] = nonEmpty(value)
                } else if key == "rdonly" || key == "ro" || key == "readonly" {
                    result.readOnly = (value != "0" && value.lowercased() != "false")
                } else if key == "noxattr" {
                    result.noXattr = (value != "0" && value.lowercased() != "false")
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
