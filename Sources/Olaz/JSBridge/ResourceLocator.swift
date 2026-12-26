import Foundation

/// Finds directories that SwiftPM copies into the target's resource bundle
/// (`resources: [.copy("JSModules"), .copy("Resources")]`).
///
/// `Bundle.module` alone breaks in a hand-assembled `.app` (its generated accessor
/// looks next to the bundle URL and otherwise at an absolute `.build` path), so the
/// app bundle's `Contents/Resources` is searched first; `scripts/make-app.sh` copies
/// `Olaz_Olaz.bundle` there.
enum ResourceLocator {
    static let resourceBundleName = "Olaz_Olaz.bundle"

    /// `<resource bundle>/<subdirectory>` (e.g. `"JSModules"`, `"Resources"`), or nil.
    static func url(forSubdirectory subdirectory: String) -> URL? {
        let fm = FileManager.default
        // A resource bundle's files sit at its root (llbuild, even when Contents/Info.plist makes
        // Bundle.resourceURL point at a non-existent Contents/Resources) or under Contents/Resources
        // (what the swiftbuild backend emits); check both roots for every bundle candidate.
        func roots(ofBundleAt url: URL) -> [URL] {
            guard fm.fileExists(atPath: url.path) else { return [] }
            var result: [URL] = []
            if let res = Bundle(url: url)?.resourceURL {
                result.append(res)
            }
            if !result.contains(where: { $0.standardizedFileURL == url.standardizedFileURL }) {
                result.append(url)
            }
            return result
        }
        var candidates: [URL] = []
        if let res = Bundle.main.resourceURL {
            candidates.append(contentsOf: roots(ofBundleAt: res.appendingPathComponent(resourceBundleName)))
            candidates.append(res)
        }
        candidates.append(contentsOf: roots(ofBundleAt: Bundle.main.bundleURL.appendingPathComponent(resourceBundleName)))
        if let modRes = Bundle.module.resourceURL {
            candidates.append(modRes)
        }
        candidates.append(Bundle.module.bundleURL)

        for base in candidates {
            let url = base.appendingPathComponent(subdirectory, isDirectory: true)
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
                return url
            }
        }
        return nil
    }

    /// A file inside a resource subdirectory, e.g. `url(for: "vendor/libsignal-protocol.js", in: "JSModules")`.
    static func url(for relativePath: String, in subdirectory: String) -> URL? {
        guard let dir = url(forSubdirectory: subdirectory) else { return nil }
        let url = dir.appendingPathComponent(relativePath)
        return FileManager.default.fileExists(atPath: url.path) ? url : nil
    }
}
