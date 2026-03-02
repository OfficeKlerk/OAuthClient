//
//  KeychainHelper.swift
//  cli-oauth21
//
//  Extracted from OAuth21Client.swift
//

import Foundation
import Security


//класс нужен для работы с keychain, чтобы сохранять, читать и удалять access token и refresh token
class KeychainHelper {
    static let shared = KeychainHelper()
    
    private init() {}
    
    //сохраняет строку в keychain по ключу
    //сначала удаляет старое значение для этого ключа, потом добавляет новое
    func save(_ data: String, for key: String) {
        let data = Data(data.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecValueData as String: data
        ]
        
        SecItemDelete(query as CFDictionary)
        SecItemAdd(query as CFDictionary, nil)
    }
    
    //достаёт строку из keychain по ключу
    func load(for key: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        
        var dataTypeRef: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &dataTypeRef)
        
        guard status == errSecSuccess, let data = dataTypeRef as? Data else {
            return nil
        }
        
        return String(data: data, encoding: .utf8)
    }
    
    //удаляет значение из keychain по ключу
    func delete(for key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key
        ]
        
        SecItemDelete(query as CFDictionary)
    }
}
