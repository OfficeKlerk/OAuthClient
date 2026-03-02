//
//  AuthViewModel.swift
//  cli-oauth21
//
import Foundation
import SwiftUI
import Combine

//держит состояние формы и управляет шагами oauth потока в UI
@MainActor
final class AuthViewModel: ObservableObject {
    @Published var isLoading: Bool = false    //флаг для показа лоадера и блокировки кнопок пока идёт запрос
    @Published var username: String = ""
    @Published var password: String = ""
    
    //имя oauth клиента которое отправляем при регистрации приложения
    @Published var clientName: String = AppConfig.oauthClientName

    // 0: начальный, 1: клиент зарегистрирован, 2: пользователь зарегистрирован, 3: аутентифицирован
    @Published var currentStep: Int = 0

    let oauthClient: OAuth21Client

    private var cancellables = Set<AnyCancellable>()

    init(oauthClient: OAuth21Client = OAuth21Client()) {
        self.oauthClient = oauthClient
        
        oauthClient.objectWillChange
            .sink { [weak self] _ in
                self?.objectWillChange.send()
            }
            .store(in: &cancellables)
    }

    //пытаемся восстановить сессию при запуске приложения и если получилось то перескакиваем на последний шаг
    func restoreSessionIfPossible() async {
        await oauthClient.restoreSessionIfPossible()
        if oauthClient.isAuthenticated {
            currentStep = 3
        }
    }

    //регистрируем приложение как oauth клиент и двигаем прогресс на шаг 1
    func registerClient() async {
        isLoading = true
        defer {
            isLoading = false
        }

        do {
            try await oauthClient.registerClient(clientName: clientName)
            oauthClient.errorMessage = nil
            currentStep = 1
        }
        catch {
            oauthClient.errorMessage = userMessage(from: error)
        }
    }

    //регистрируем пользователя на сервере и двигаем прогресс на шаг 2
    func registerUser() async {
        isLoading = true
        defer {
            isLoading = false
        }

        do {
            try await oauthClient.registerUser(username: username, password: password)
            oauthClient.errorMessage = nil
            currentStep = 2
        }
        catch {
            oauthClient.errorMessage = userMessage(from: error)
        }
    }
    
    //запускаем oauth авторизацию получаем токены и двигаем прогресс на шаг 3
    func authenticate() async {
        isLoading = true
        defer {
            isLoading = false
        }

        do {
            try await oauthClient.authenticate(username: username, password: password)
            oauthClient.errorMessage = nil
            currentStep = 3
        }
        catch {
            oauthClient.errorMessage = userMessage(from: error)
        }
    }

    //полный сброс прогресса и данных формы чтобы начать поток заново
    func resetFlow() {
        currentStep = 0
        username = ""
        password = ""
        oauthClient.reset()
    }

    //выход из аккаунта и возврат на начальный шаг
    func logout() {
        oauthClient.logout()
        currentStep = 1
    }

    //приводим разные ошибки к одному сообщению которое можно показать в alert
    private func userMessage(from error: Error) -> String {
        if let api = error as? APIError {
            return api.userMessage
        }
        if error is URLError {
            return APIError.network.userMessage
        }
        
        return (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    }
}
