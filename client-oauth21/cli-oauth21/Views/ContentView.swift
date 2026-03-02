//
//  ContentView.swift
//  cli-oauth21
//
import SwiftUI

//корневой экран приложения: показывает профиль, если пользователь авторизован, иначе — экран входа
struct ContentView: View {
    @StateObject private var viewModel = AuthViewModel()

    var body: some View {
        NavigationView {
            Group {
                //выбираем, какой экран отобразить, исходя из статуса аутентификации
                if viewModel.oauthClient.isAuthenticated {
                    ProfileView(
                        oauthClient: viewModel.oauthClient,
                        isLoading: $viewModel.isLoading
                    )
                }
                else {
                    LoginView(viewModel: viewModel)
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .overlay(loadingOverlay)         //индикатор прогресса поверх контента во время сетевых операций
            .overlay(alignment: .top) {      //баннер-сообщение сверху, исчезает автоматически через 2 секунды
                if let msg = viewModel.oauthClient.bannerMessage {
                    BannerView(text: msg)
                        .padding(.top, 72)
                        .padding(.horizontal, 16)
                        .transition(.move(edge: .top).combined(with: .opacity))
                        .onAppear {
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                                withAnimation { viewModel.oauthClient.bannerMessage = nil }
                            }
                        }
                }
            }
            .task { //при появлении экрана пробуем восстановить сессию
                await viewModel.restoreSessionIfPossible()
            }   //показываем alert при наличии errorMessage
            .alert(Localization.text("error_title"), isPresented: .constant(viewModel.oauthClient.errorMessage != nil)) {
                Button(Localization.text("ok")) { viewModel.oauthClient.errorMessage = nil }
            } message: {
                Text(viewModel.oauthClient.errorMessage ?? Localization.text("error_server"))
            }
        }
    }

    //оверлей с ProgressView, который блокирует интерфейс во время загрузки
    private var loadingOverlay: some View {
        Group {
            if viewModel.isLoading {
                ZStack {
                    Color.black.opacity(0.3)
                        .ignoresSafeArea()

                    VStack(spacing: 16) {
                        ProgressView()
                            .scaleEffect(1.5)

                        Text(Localization.text("processing"))
                            .font(.headline)
                            .foregroundStyle(.primary)
                    }
                    .padding(30)
                    .background(.regularMaterial)
                    .cornerRadius(15)
                }
            }
        }
    }
}
