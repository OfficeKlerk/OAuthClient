//
//  OAuth21Client.swift
//  cli-oauth21
//  Created by Dmitry Alexandrov on 27.10.2025.
//
import Foundation
import CryptoKit

//класс для локализации строк по ключу из Localizable.strings
class Localization {
    //берёт строку по ключу из локализации и возвращает её
    static func text(_ key: String) -> String {
        NSLocalizedString(key, comment: "")
    }
}

//enum для единого маппинга ошибок для UI
enum APIError: LocalizedError {
    case http(status: Int)  //ошибка с http статус кодом от сервера
    case network            //нет соединения
    case invalidURL         //не получилось собрать корректный url для запроса
    case notAuthenticated   //нет токена или сессия не активна
    case invalidResponse    //сервер вернул что то не то или не получилось распарсить

    //возвращает текст ошибки для alert через userMessage
    var errorDescription: String? {
        userMessage
    }

    //превращает разные ошибки в удобные сообщения
    var userMessage: String {
        switch self {
        case .http(status: 400):
            return Localization.text("error_400")
            
        case .http(status: 401):
            return Localization.text("error_401")
            
        case .http(status: 429):
            return Localization.text("error_429")
            
        case .http:
            return Localization.text("error_server")
            
        case .network:
            return Localization.text("error_network")
            
        case .invalidURL:
            return Localization.text("error_invalid_url")
            
        case .notAuthenticated:
            return Localization.text("error_not_authenticated")
            
        case .invalidResponse:
            return Localization.text("error_decoding")
        }
    }
}

//основной клиент
public class OAuth21Client: ObservableObject {
    //достаем baseURL
    private var baseURL : String {
        AppConfig.baseURL
    }
    
    private var clientId: String?
    private var codeVerifier: String?

    //обёртка над keychain чтобы сохранять access и refresh токены
    private let tokenManager: TokenManager
    
    @Published var accessToken: String?
    
    @Published var isAuthenticated = false
    @Published var userProfile: UserProfile?
    @Published var errorMessage: String?
    
    //текст короткого уведомления для баннера
    @Published var bannerMessage: String?

    //текущий access token чтобы UI мог его использовать например для таймера истечения
    var currentAccessToken: String? {
        accessToken
    }
    
    //инициализация клиента и попытка поднять сессию если токен уже лежит в keychain
    init(tokenManager: TokenManager = .shared) {
        self.tokenManager = tokenManager
        if tokenManager.accessToken != nil {
            self.isAuthenticated = true
        }
        
        self.accessToken = tokenManager.accessToken
    }

    private func setTokens(access: String, refresh: String) async {
        tokenManager.save(accessToken: access, refreshToken: refresh)
        await MainActor.run {
            self.accessToken = access
        }
    }
    
    //проверяет есть ли токен и пытается сходить в /userinfo чтобы восстановить сессию после перезапуска приложения
    @MainActor
    public func restoreSessionIfPossible() async {
        //если есть токен
        guard tokenManager.accessToken != nil else {
            self.isAuthenticated = false
            return
        }
        
        //делаем запрос
        do {
            try await fetchUserInfo()
            self.errorMessage = nil
            self.isAuthenticated = true
        }
        catch {
            self.errorMessage = (error as? APIError)?.userMessage ?? error.localizedDescription
            self.logout()
        }
    }

    // MARK: - Client Registration
    public func registerClient(clientName: String) async throws {
        guard let url = URL(string: "\(baseURL)/client-registration") else {
            throw OAuthError.invalidURL
        }
        
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        let body: [String: Any] = [
            "client_name": clientName,
            "redirect_uris": ["demoapp://oauth-callback"],
            "client_type": "public"
        ]
        
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        
        let (data, response) = try await URLSession.shared.data(for: request)
        
        if let responseString = String(data: data, encoding: .utf8) {
            print("Client registration response: \(responseString)")
        }
        
        guard let httpResponse = response as? HTTPURLResponse else {
            throw OAuthError.serverError("Invalid response from server")
        }
        
        print("Client registration status: \(httpResponse.statusCode)")
        
        if httpResponse.statusCode == 200 {
            let clientInfo = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            clientId = clientInfo?["client_id"] as? String
            
            if let clientId = clientId {
                print("Client registered successfully: \(clientId)")
                UserDefaults.standard.set(clientId, forKey: "oauth_client_id")
            }
            else {
                throw OAuthError.serverError("Client ID not found in response")
            }
        }
        else {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw OAuthError.serverError("Client registration failed: \(errorMessage)")
        }
    }
    
    // MARK: - User Registration
    public func registerUser(username: String, password: String) async throws {
        guard let url = URL(string: "\(baseURL)/user/register") else {
            throw OAuthError.invalidURL
        }
        
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        let body: [String: Any] = [
            "username": username,
            "password": password
        ]
        
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        
        let (data, response) = try await URLSession.shared.data(for: request)
        
        if let responseString = String(data: data, encoding: .utf8) {
            print("User registration response: \(responseString)")
        }
        
        guard let httpResponse = response as? HTTPURLResponse else {
            throw OAuthError.serverError("Invalid response from server")
        }
        
        print("User registration status: \(httpResponse.statusCode)")
        
        if httpResponse.statusCode == 201 {
            print("User \(username) registered successfully")
        }
        else {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw OAuthError.serverError("User registration failed: \(errorMessage)")
        }
    }
    
    // MARK: - OAuth 2.1 Authentication Flow
    public func authenticate(username: String, password: String) async throws -> [String: Any] {
        if clientId == nil {
            clientId = UserDefaults.standard.string(forKey: "oauth_client_id")
        }
        
        guard let clientId = clientId else {
            throw OAuthError.clientNotRegistered
        }
        
        print("=== AUTHENTICATION STARTED ===")
        print("Username: \(username)")
        print("Client ID: \(clientId)")
        
        let (codeVerifier, codeChallenge) = generatePKCE()
        self.codeVerifier = codeVerifier
        
        print("=== STEP 1: REQUESTING AUTHORIZATION CODE ===")
        let authResponse = try await requestAuthorizationCode(
            username: username,
            password: password,
            clientId: clientId,
            codeChallenge: codeChallenge
        )
        
        guard let authCode = authResponse["authorization_code"] as? String else {
            print("No authorization code in response: \(authResponse)")
            throw OAuthError.invalidResponse
        }
        
        print("Received authorization code: \(authCode)")
        
        print("=== STEP 2: EXCHANGING CODE FOR TOKENS ===")
        let tokens = try await exchangeCodeForTokens(
            authCode: authCode,
            clientId: clientId,
            codeVerifier: codeVerifier
        )
        
        print("=== AUTHENTICATION SUCCESSFUL ===")
        print("Tokens received: \(tokens.keys)")
        
        if let accessToken = tokens["access_token"] as? String,
           let refreshToken = tokens["refresh_token"] as? String {
            await setTokens(access: accessToken, refresh: refreshToken)
            print("Tokens saved")
        }
        
        await MainActor.run {
            self.isAuthenticated = true
            self.bannerMessage = Localization.text("banner_logged_in")
        }
        
        return tokens
    }
    
    // MARK: - PKCE Implementation
    private func generatePKCE() -> (verifier: String, challenge: String) {
        let verifier = generateRandomString(length: 43)
        let challenge = generateCodeChallenge(verifier: verifier)
        
        print("=== PKCE GENERATION ===")
        print("Code verifier: \(verifier)")
        print("Code challenge: \(challenge)")
        print("Verifier length: \(verifier.count)")
        
        return (verifier, challenge)
    }


    private func generateCodeChallenge(verifier: String) -> String {
        let verifierData = Data(verifier.utf8)
        let hash = Data(SHA256.hash(data: verifierData))
        let challenge = base64URLEncode(hash)
        
        print("=== CODE CHALLENGE CALCULATION ===")
        print("Verifier data: \(verifierData.count) bytes")
        print("Hash: \(hash.count) bytes")
        print("Final challenge: \(challenge)")
        
        return challenge
    }
    

    private func generateRandomString(length: Int) -> String {
        let characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
        return String((0..<length).map { _ in characters.randomElement()! })
    }
        

    private func base64URLEncode(_ data: Data) -> String {
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    
    // MARK: - OAuth Endpoints
    private func requestAuthorizationCode(username: String, password: String, clientId: String, codeChallenge: String) async throws -> [String: Any] {
        guard let url = URL(string: "\(baseURL)/oauth/authorize") else {
            throw OAuthError.invalidURL
        }
        
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        let body: [String: Any] = [
            "username": username,
            "password": password,
            "client_id": clientId,
            "redirect_uri": "demoapp://oauth-callback",
            "code_challenge": codeChallenge,
            "code_challenge_method": "S256",
            "scope": "openid profile"
        ]
        
        print("=== AUTHORIZATION REQUEST BODY ===")
        print("Body: \(body)")
        
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        
        let (data, response) = try await URLSession.shared.data(for: request)
        
        if let responseString = String(data: data, encoding: .utf8) {
            print("=== AUTHORIZATION RESPONSE ===")
            print("Status code: \((response as? HTTPURLResponse)?.statusCode ?? -1)")
            print("Response: \(responseString)")
        }
        
        guard let httpResponse = response as? HTTPURLResponse else {
            throw OAuthError.serverError("Invalid response")
        }
        
        guard httpResponse.statusCode == 200 else {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw OAuthError.serverError("Authorization request failed: \(errorMessage)")
        }
        
        guard let responseData = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw OAuthError.serverError("Invalid authorization response format")
        }
        
        return responseData
    }
    
    //делает запрос на /oauth/token с grant_type authorization_code и получает access и refresh токены
    private func exchangeCodeForTokens(authCode: String, clientId: String, codeVerifier: String) async throws -> [String: Any] {
        guard let url = URL(string: "\(baseURL)/oauth/token") else {
            throw OAuthError.invalidURL
        }
        
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        let body: [String: Any] = [
            "grant_type": "authorization_code",
            "code": authCode,
            "client_id": clientId,
            "redirect_uri": "demoapp://oauth-callback",
            "code_verifier": codeVerifier
        ]
        
        print("=== TOKEN REQUEST BODY ===")
        print("Auth code: \(authCode)")
        print("Client ID: \(clientId)")
        print("Code verifier: \(codeVerifier)")
        print("Body: \(body)")
        
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        
        let (data, response) = try await URLSession.shared.data(for: request)
        
        if let responseString = String(data: data, encoding: .utf8) {
            print("=== TOKEN RESPONSE ===")
            print("Status code: \((response as? HTTPURLResponse)?.statusCode ?? -1)")
            print("Response: \(responseString)")
        }
        
        guard let httpResponse = response as? HTTPURLResponse else {
            throw OAuthError.serverError("Invalid response")
        }
        
        guard httpResponse.statusCode == 200 else {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw OAuthError.serverError("Token exchange failed: \(errorMessage)")
        }
        
        guard let tokens = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw OAuthError.serverError("Invalid token response format")
        }
        
        return tokens
    }
    
    //обновляет access token по refresh token и сохраняет новую пару токенов
    private func refreshAccessToken() async throws {
        //проверяем ошибки
        guard let refreshToken = tokenManager.refreshToken else {
            throw APIError.notAuthenticated
        }
        
        if clientId == nil {
            clientId = UserDefaults.standard.string(forKey: "oauth_client_id")
        }
        
        guard let clientId = clientId else {
            throw OAuthError.clientNotRegistered
        }

        guard let url = URL(string: "\(baseURL)/oauth/token") else {
            throw APIError.invalidURL
        }

        
        //собираем запрос
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let body: [String: Any] = [
            "grant_type": "refresh_token",
            "refresh_token": refreshToken,
            "client_id": clientId
        ]
        
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        
        let (data, httpResponse) = try await URLSession.shared.data(for: request)
        guard let httpResponse = httpResponse as? HTTPURLResponse else {
            throw APIError.invalidResponse
        }

        //проверяем что сервер ответил 200 ок
        guard httpResponse.statusCode == 200 else {
            if httpResponse.statusCode == 400 || httpResponse.statusCode == 401 { logout() }
            throw APIError.http(status: httpResponse.statusCode)
        }

        //пытаемся распарсить тело ответа в словарь чтобы достать токены
        guard let tokens = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw APIError.invalidResponse
        }

        //достаём access_token и refresh_token из ответа и сохраняем их в keychain через tokenManager
        if let accessToken = tokens["access_token"] as? String,
           let newRefreshToken = tokens["refresh_token"] as? String {
            await setTokens(access: accessToken, refresh: newRefreshToken)
        }

        //обновляем состояние UI и показываем баннер что токен обновился
        await MainActor.run {
            self.isAuthenticated = true
            self.bannerMessage = Localization.text("banner_token_refreshed")
        }
    }

    //вручную вызывает refresh токена по кнопке на профиле
    public func forceRefresh() async throws {
        try await refreshAccessToken()
    }

    //выполняет запрос и если ловит 401 то делает refresh и повторяет запрос один раз
    private func authorizedData(for request: URLRequest, retryOnAuthFailure: Bool = true) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await URLSession.shared.data(for: request)
        
        //проверяем что ответ это httpURLRespons
        guard let http = response as? HTTPURLResponse else {
            throw OAuthError.serverError("Invalid response")
        }

        //если получили 401 и это первая попытка, то обновляем токен и повторяем запрос один раз
        if http.statusCode == 401, retryOnAuthFailure {
            try await refreshAccessToken()
            var retry = request
            if let accessToken = tokenManager.accessToken {
                retry.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
            }
            return try await authorizedData(for: retry, retryOnAuthFailure: false)
        }

        return (data, http)
    }

    //делает запрос в /userinfo с bearer токеном и обновляет userProfile
    func fetchUserInfo() async throws -> UserProfile {
        //проверяем что есть access token
        guard let accessToken = tokenManager.accessToken else {
            throw APIError.notAuthenticated
        }

        //собираем url для /userinfo
        guard let url = URL(string: "\(baseURL)/userinfo") else {
            throw APIError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")

        //делаем запрос через обёртку которая умеет refresh и обрабатывает ошибки
        let (data, httpResponse) = try await authorizedData(for: request)

        //для отладки печатаем ответ сервера как строку если он читается в utf8
        if let responseString = String(data: data, encoding: .utf8) {
            print("=== USERINFO RESPONSE ===")
            print("Status code: \(httpResponse.statusCode)")
            print("Response: \(responseString)")
        }

        //проверяем что ответ 200 иначе кидаем ошибку с кодом статуса
        guard httpResponse.statusCode == 200 else {
            throw APIError.http(status: httpResponse.statusCode)
        }
        
        //парсим ответ /userinfo в UserProfile и возвращаем профиль
        do {
            let profile = try JSONDecoder().decode(UserProfile.self, from: data)
            await MainActor.run { self.userProfile = profile }
            return profile
        }
        catch {
            throw APIError.invalidResponse
        }
    }

    //выход из аккаунта очищает токены и сбрасывает состояние UI
    public func logout() {
        tokenManager.clear()
        
        Task { @MainActor in
            isAuthenticated = false
            userProfile = nil
            accessToken = nil
            bannerMessage = Localization.text("banner_logged_out")
        }
    }
    
    //полный сброс прогресса
    public func reset() {
        logout()
        clientId = nil
        UserDefaults.standard.removeObject(forKey: "oauth_client_id")
    }
    
}

//enum ошибок для oauth логики чтобы нормально пробрасывать причины падения запросов
public enum OAuthError: LocalizedError {
    case invalidURL
    case clientNotRegistered
    case serverError(String)
    case invalidResponse
    case notAuthenticated
    
    //текст ошибок который показывается в UI и в логах
    public var errorDescription: String? {
        switch self {
        case .invalidURL: 
            return "Invalid server URL"
        case .clientNotRegistered: 
            return "Client not registered"
        case .serverError(let message): 
            return "Server error: \(message)"
        case .invalidResponse: 
            return "Invalid server response"
        case .notAuthenticated: 
            return "Not authenticated"
        }
    }
}
