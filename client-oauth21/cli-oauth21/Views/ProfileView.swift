import SwiftUI

//экран профиля после успешной авторизации
struct ProfileView: View {
    //клиент oauth с токенами и данными профиля
    @ObservedObject var oauthClient: OAuth21Client
    
    @Binding var isLoading: Bool

    //вычисленная дата истечения access token для таймера
    @State private var expDate: Date?
    
    //текущее время для пересчёта оставшихся секунд
    @State private var now = Date()
    
    //защита от бесконечного автообновления когда таймер дошёл до нуля
    @State private var didAutoRefresh = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                //шапка с иконкой и подзаголовком
                header

                //карточка с данными пользователя
                profileCard

                //карточка с оставшимся временем жизни токена
                tokenTimerCard

                //действия обновления токена и выхода
                buttons
            }
            .padding()
        }
        .navigationTitle(Localization.text("profile_title"))
        //при появлении экрана загружаем профиль с сервера
        .task {
            if oauthClient.isAuthenticated {
                await loadProfile()
            }
        }
        //раз в секунду пересчитываем дату истечения токена из jwt
        .onReceive(Timer.publish(every: 1, on: .main, in: .common).autoconnect()) { date in
            now = date
            expDate = oauthClient.currentAccessToken.flatMap(JWTDecoder.expirationDate)
        }
        //когда дошли до 0:00:00 пытаемся один раз автообновить токен
        .onChange(of: remainingSeconds) { value in
            guard value == 0 else {
                didAutoRefresh = false
                return
            }
            guard !didAutoRefresh else {
                return
            }
            didAutoRefresh = true

            Task {
                await autoRefreshIfNeeded()
            }
        }
    }

    //верхний блок с названием экрана
    private var header: some View {
        HStack(spacing: 12) {
            //аватар-иконка
            Image(systemName: "person.crop.circle")
                .font(.system(size: 54))
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 4) {
                //основной заголовок
                Text(Localization.text("main_screen"))
                    .font(.headline)
                //подзаголовок
                Text(Localization.text("user_profile"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Spacer()
        }
    }

    //карточка с полями профиля
    private var profileCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            //показываем короткий id
            InfoRow(label: Localization.text("field_id"), value: shortId(oauthClient.userProfile?.sub))
            //имя пользователя из профиля
            InfoRow(label: Localization.text("field_username"), value: oauthClient.userProfile?.name ?? "—")

            //вывод даты обновления профиля если есть updatedAt
            if let updatedAt = oauthClient.userProfile?.updatedAt {
                let date = Date(timeIntervalSince1970: TimeInterval(updatedAt))
                InfoRow(label: Localization.text("field_updated"), value: date.formatted(date: .numeric, time: .omitted))
            }
            else {
                //заглушка если поле отсутствует
                InfoRow(label: Localization.text("field_updated"), value: "—")
            }
        }
        .padding(14)
        .background(.thinMaterial)
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    //карточка таймера истечения токена
    private var tokenTimerCard: some View {
        VStack(spacing: 10) {
            HStack {
                //иконка таймера
                Image(systemName: "clock")
                //заголовок карточки
                Text(Localization.text("expires_in"))
                    .font(.headline)
                Spacer()
            }

            //отображение оставшегося времени
            Text(formattedRemainingTime)
                .font(.system(size: 56, weight: .bold))
        }
        .padding(14)
        .background(.thinMaterial)
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    //кнопки действий
    private var buttons: some View {
        VStack(spacing: 12) {
            //принудительное обновление токена и перезагрузка профиля
            Button {
                Task {
                    await refreshTokenAndProfile()
                }
            } label: {
                Label(Localization.text("refresh_token"), systemImage: "arrow.triangle.2.circlepath")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .disabled(isLoading)

            //выход из аккаунта с удалением токенов
            Button(role: .destructive) {
                oauthClient.logout()
            } label: {
                Label(Localization.text("logout"), systemImage: "rectangle.portrait.and.arrow.right")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(isLoading)
        }
    }
    
    //количество секунд до истечения токена
    private var remainingSeconds: Int {
        guard let expDate else { return 0 }
        return max(0, Int(expDate.timeIntervalSince(now)))
    }

    //форматирование оставшегося времени до истечения токена
    private var formattedRemainingTime: String {
        let total = max(0, remainingSeconds)
        let h = total / 3600
        let m = (total % 3600) / 60
        let s = total % 60
        return String(format: "%d:%02d:%02d", h, m, s)
    }

    //сокращает длинные идентификаторы для отображения в UI
    private func shortId(_ value: String?) -> String {

        guard let value, !value.isEmpty else {
            return "—"
        }
        
        if value.count <= 10 {
            return value
        }

        
        let prefix = String(value.prefix(10))
        return prefix + "…"
    }

    //загружает профиль пользователя и обновляет сообщения об ошибках
    private func loadProfile() async {
        //включаем индикатор загрузки
        isLoading = true
        
        //выключаем индикатор при выходе
        defer {
            isLoading = false
        }
        do {
            try await oauthClient.fetchUserInfo()
            await MainActor.run {
                //очищаем ошибку при успехе
                oauthClient.errorMessage = nil
            }
        }
        catch {
            await MainActor.run {
                //переводим ошибку в понятный текст
                oauthClient.errorMessage = userMessage(from: error)
            }
        }
    }

    //обновляет токен и затем перезагружает профиль
    private func refreshTokenAndProfile() async {
        //включаем индикатор загрузки
        isLoading = true
        
        //выключаем индикатор при выходе
        defer {
            isLoading = false
        }
        do {
            //обновляем access token
            try await oauthClient.forceRefresh()
            
            //запрашиваем профиль
            try await oauthClient.fetchUserInfo()
            await MainActor.run {
                //очищаем ошибку при успехе
                oauthClient.errorMessage = nil
            }
        }
        catch {
            //показываем сообщение об ошибке
            await MainActor.run { oauthClient.errorMessage = userMessage(from: error) }
        }
    }
    
    //автообновление токена при истечении
    private func autoRefreshIfNeeded() async {
        guard oauthClient.isAuthenticated else { return }
        
        isLoading = true
        defer { isLoading = false }
        
        do {
            try await oauthClient.forceRefresh()
            expDate = oauthClient.currentAccessToken.flatMap(JWTDecoder.expirationDate)
        } catch {
            await MainActor.run { oauthClient.errorMessage = userMessage(from: error) }
        }
    }

    //маппит разные типы ошибок в пользовательское сообщение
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
