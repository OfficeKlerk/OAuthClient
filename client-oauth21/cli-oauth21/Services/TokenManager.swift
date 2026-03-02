//
//  TokenManager.swift
//  cli-oauth21
//
//  Central place for storing/clearing tokens. Optional helper used for project structure.
//

import Foundation

//класс управляет токенами
final class TokenManager {
    static let shared = TokenManager()  //один общий экземпляр чтобы везде использовать одно и то же хранилище токенов
    private init() {}

    //ключи под которыми access и refresh токены лежат в keychain
    private enum Keys {
        static var access: String {
            AppConfig.keychainAccessKey
        }
        static var refresh: String {
            AppConfig.keychainRefreshKey
        }
    }

    //достаём access token из keychain по ключу
    var accessToken: String? {
        KeychainHelper.shared.load(for: Keys.access)
    }
    
    //достаём refresh token из keychain по ключу
    var refreshToken: String? {
        KeychainHelper.shared.load(for: Keys.refresh)
    }
    
    //сохраняем новую пару токенов в keychain
    func save(accessToken: String, refreshToken: String) {
        KeychainHelper.shared.save(accessToken, for: Keys.access)
        KeychainHelper.shared.save(refreshToken, for: Keys.refresh)
    }

    //полностью очищаем токены из keychain
    func clear() {
        KeychainHelper.shared.delete(for: Keys.access)
        KeychainHelper.shared.delete(for: Keys.refresh)
    }
}
