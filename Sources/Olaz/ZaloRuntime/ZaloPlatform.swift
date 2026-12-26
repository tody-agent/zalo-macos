import Foundation
import os

private let platformLog = Logger(subsystem: "app.olaz", category: "platform")

/// Host-side state the bridge exposes to the renderer: data directories, the
/// device identity (`imei`), electron-store files, client constants.
///
/// Olaz keeps its own data directory — it never touches the official
/// app's `~/Library/Application Support/ZaloData`.
@MainActor
final class ZaloPlatform {
    /// Values the Electron main process passes to renderer pages.
    struct ClientIdentity {
        /// `type` query parameter of the macOS client.
        var clientType = ClientFingerprint.clientType
        var clientVersion = ClientFingerprint.defaultClientVersion
    }

    let appVersion: String
    let identity: ClientIdentity
    let userData: URL
    let fileManager = FileManager.default
    private let pinnedWritableRoots: [String]
    private let pinnedReadableRoots: [String]
    private var authorizedPickedFiles: Set<String> = []

    init(appVersion: String,
         clientVersion: String = ClientFingerprint.defaultClientVersion,
         userData: URL = ZaloPlatform.defaultUserData) {
        self.appVersion = appVersion
        self.identity = ClientIdentity(clientType: ClientFingerprint.clientType, clientVersion: clientVersion)
        self.userData = userData
        let tempDir = fileManager.temporaryDirectory.appendingPathComponent("Olaz", isDirectory: true)
        try? fileManager.createDirectory(at: userData, withIntermediateDirectories: true)
        try? fileManager.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let downloads = fileManager.urls(for: .downloadsDirectory, in: .userDomainMask)[0].path
        let caches = fileManager.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Olaz", isDirectory: true).path
        let legacy = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("SwiftZalo/ZaloData", isDirectory: true).path
        let writable = [userData.path, tempDir.path, downloads].map(Self.canonicalPath).filter { !$0.isEmpty && $0 != "/" }
        self.pinnedWritableRoots = writable
        self.pinnedReadableRoots = writable + [caches, legacy].map(Self.canonicalPath).filter { !$0.isEmpty && $0 != "/" }
    }

    nonisolated static var defaultUserData: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Olaz/ZaloData", isDirectory: true)
    }

    /// Stable per-install device id (the official client calls it `imei`).
    var imei: String {
        let key = "olaz.imei"
        if let existing = UserDefaults.standard.string(forKey: key) { return existing }
        let fresh = UUID().uuidString.lowercased()
        UserDefaults.standard.set(fresh, forKey: key)
        return fresh
    }

    /// Electron `app.getPath(name)`.
    func path(_ name: String) -> String {
        let fm = fileManager
        switch name {
        case "userData", "appData":
            return userData.path
        case "temp":
            return fm.temporaryDirectory.appendingPathComponent("Olaz").path
        case "home":
            return fm.homeDirectoryForCurrentUser.path
        case "downloads":
            return fm.urls(for: .downloadsDirectory, in: .userDomainMask)[0].path
        case "documents":
            return fm.urls(for: .documentDirectory, in: .userDomainMask)[0].path
        case "desktop":
            return fm.urls(for: .desktopDirectory, in: .userDomainMask)[0].path
        case "pictures":
            return fm.urls(for: .picturesDirectory, in: .userDomainMask)[0].path
        case "logs":
            return userData.appendingPathComponent("logs").path
        default:
            platformLog.notice("getPath(\(name, privacy: .public)) → userData")
            return userData.path
        }
    }

    // MARK: electron-store files (<userData>/<name>.json)

    func storeURL(_ name: String) -> URL {
        var safe = name
            .replacingOccurrences(of: "\0", with: "")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\\", with: "_")
            .replacingOccurrences(of: "..", with: "_")
        while safe.hasPrefix(".") { safe.removeFirst() }
        if safe.isEmpty { safe = "config" }
        return userData.appendingPathComponent("\(safe).json")
    }

    func readStore(_ name: String) -> [String: Any] {
        guard let data = try? Data(contentsOf: storeURL(name)),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [:] }
        return object
    }

    func writeStore(_ name: String, _ object: [String: Any]) throws {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: storeURL(name), options: .atomic)
    }

    // MARK: Path confinement

    /// Resolves symlinks left-to-right before applying any subsequent `..` segment, including dangling symlinks.
    /// Returns "" for empty, NUL-containing, relative, or symlink-loop paths.
    nonisolated static func canonicalPath(_ path: String) -> String {
        guard !path.isEmpty, path.hasPrefix("/"), !path.contains("\0") else { return "" }
        let fm = FileManager.default
        var queue = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var resolved: [String] = []
        var bounces = 0
        var index = 0
        while index < queue.count {
            let segment = queue[index]
            index += 1
            if segment.isEmpty || segment == "." { continue }
            if segment == ".." {
                if !resolved.isEmpty { resolved.removeLast() }
                continue
            }
            let candidate = "/" + (resolved + [segment]).joined(separator: "/")
            var info = Darwin.stat()
            if lstat(candidate, &info) == 0, (info.st_mode & S_IFMT) == S_IFLNK {
                bounces += 1
                guard bounces <= 32, let target = try? fm.destinationOfSymbolicLink(atPath: candidate) else { return "" }
                guard !target.contains("\0") else { return "" }
                let targetParts = target.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
                if target.hasPrefix("/") { resolved.removeAll() }
                queue = targetParts + Array(queue[index...])
                index = 0
                continue
            }
            resolved.append(segment)
        }
        return "/" + resolved.joined(separator: "/")
    }

    func authorizePickedFiles(_ urls: [URL]) {
        for url in urls where url.isFileURL {
            let canonical = Self.canonicalPath(url.path)
            if !canonical.isEmpty, canonical != "/" {
                authorizedPickedFiles.insert(canonical)
            }
        }
    }

    /// True if `path` is one of the writable roots or resides inside one (used by save-directory checks).
    func isWritable(_ path: String) -> Bool {
        let resolved = Self.canonicalPath(path)
        guard !resolved.isEmpty else { return false }
        return pinnedWritableRoots.contains { resolved == $0 || resolved.hasPrefix($0 + "/") }
    }

    /// Canonical path strictly *inside* a writable root (never the root directory itself).
    func canonicalWritableItemPath(_ path: String) -> String? {
        let resolved = Self.canonicalPath(path)
        guard !resolved.isEmpty, pinnedWritableRoots.contains(where: { resolved.hasPrefix($0 + "/") }) else { return nil }
        return resolved
    }

    /// Canonical path inside a readable root or explicitly picked by the user.
    func canonicalReadablePath(_ path: String) -> String? {
        let resolved = Self.canonicalPath(path)
        guard !resolved.isEmpty else { return nil }
        if authorizedPickedFiles.contains(resolved)
            || pinnedReadableRoots.contains(where: { resolved == $0 || resolved.hasPrefix($0 + "/") }) {
            return resolved
        }
        return nil
    }
}
