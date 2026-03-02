//
//  Config.swift
//  cli-oauth21
//
//  Created by Леон Слободян on 02.03.2026.
//

import Foundation

//вспомогательный класс, чтобы доставать данные из конфигов, а то хардкодить нельзя(
class AppConfig {
    static var baseURL: String {
        guard let value = Bundle.main.object(forInfoDictionaryKey: "BASE_URL") as? String,
              !value.isEmpty else {
            fatalError("BASE_URL is missing in Info.plist")
        }
        return value
    }
    
    static var keychainAccessKey: String {
        guard let v = Bundle.main.object(forInfoDictionaryKey: "KEYCHAIN_ACCESS_KEY") as? String, !v.isEmpty else {
            fatalError("KEYCHAIN_ACCESS_KEY missing")
        }
        return v
    }

    static var keychainRefreshKey: String {
        guard let v = Bundle.main.object(forInfoDictionaryKey: "KEYCHAIN_REFRESH_KEY") as? String, !v.isEmpty else {
            fatalError("KEYCHAIN_REFRESH_KEY missing")
        }
        return v
    }
    
    static var oauthClientName: String {
        guard let v = Bundle.main.object(forInfoDictionaryKey: "OAUTH_CLIENT_NAME") as? String, !v.isEmpty else {
            fatalError("OAUTH_CLIENT_NAME missing")
        }
        return v
    }
}
