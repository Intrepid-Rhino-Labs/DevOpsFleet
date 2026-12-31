// Makes keys in this Mac's Secure Enclave and signs with them, for the fleet-proto prototype.
//   new                  prints the key's handle and its public key (x9.63), both base64
//   sign HANDLE DIGEST   prints a signature (DER, base64) of a SHA-256 digest (base64)
// The handle is encrypted by the Enclave and works only on this Mac. Exits 3 on a Mac without an Enclave.
import CryptoKit
import Foundation

struct Given: Digest {
    static var byteCount: Int { 32 }
    let bytes: [UInt8]
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try bytes.withUnsafeBytes(body) }
    static func == (l: Given, r: Given) -> Bool { l.bytes == r.bytes }
    func hash(into h: inout Hasher) { h.combine(bytes) }
    func makeIterator() -> Array<UInt8>.Iterator { bytes.makeIterator() }
    var description: String { "SHA-256 digest" }
}

func stop(_ why: String, _ code: Int32) -> Never {
    FileHandle.standardError.write(Data((why + "\n").utf8))
    exit(code)
}

guard SecureEnclave.isAvailable else { stop("this Mac has no Secure Enclave", 3) }
let args = CommandLine.arguments
do {
    if args.count == 2, args[1] == "new" {
        let key = try SecureEnclave.P256.Signing.PrivateKey()
        print(key.dataRepresentation.base64EncodedString(), key.publicKey.x963Representation.base64EncodedString())
    } else if args.count == 4, args[1] == "sign", let handle = Data(base64Encoded: args[2]),
              let digest = Data(base64Encoded: args[3]), digest.count == Given.byteCount {
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle)
        print(try key.signature(for: Given(bytes: [UInt8](digest))).derRepresentation.base64EncodedString())
    } else {
        stop("usage: new | sign HANDLE DIGEST", 2)
    }
} catch {
    stop("\(error)", 1)
}
