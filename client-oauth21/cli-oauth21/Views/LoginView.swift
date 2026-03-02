//
//  LoginView.swift
//  cli-oauth21
//

import SwiftUI

//отображает форму логина и управляет шагами регистрации/аутентификации
struct LoginView: View {
    //viewModel с состояниями ввода, шага и загрузки
    @ObservedObject var viewModel: AuthViewModel

    var body: some View {
        VStack(spacing: 20) {
            //иконка для обозначения экрана авторизации
            Image(systemName: "lock.shield")
                .font(.system(size: 60))
                .foregroundStyle(.tint)

            //подзаголовок с инструкцией
            Text(Localization.text("login_subtitle"))
                .font(.headline)
                .foregroundColor(.secondary)

            //основной блок с формой и кнопками в зависимости от шага
            authenticationView

            Spacer()
        }
        .padding()
        .navigationTitle(Localization.text("login_title"))
    }

    //контейнер для всех секций flow
    private var authenticationView: some View {
        VStack(spacing: 20) {
            //шаг 1: ввод логина и пароля
            credentialsSection

            //шаг 2 показываем только пока клиент не зарегистрирован
            if viewModel.currentStep == 0 {
                clientRegistrationSection
            }

            //шаг 3 показываем после регистрации клиента (в том числе после выхода)
            if viewModel.currentStep >= 1 {
                userRegistrationSection
            }

            //шаг 4 показываем после регистрации клиента
            if viewModel.currentStep >= 1 {
                authenticationSection
            }

            //сброс показываем после начала процесса
            if viewModel.currentStep > 0 {
                resetSection
            }
        }
    }

    //секция ввода учетных данных
    private var credentialsSection: some View {
        VStack(spacing: 16) {
            //заголовок шага 1
            Text(Localization.text("step1_title"))
                .font(.headline)
                .foregroundColor(.primary)

            //ввод имени пользователя
            TextField(Localization.text("username"), text: $viewModel.username)
                .textFieldStyle(RoundedBorderTextFieldStyle())
                .autocapitalization(.none)
                .disabled(viewModel.isLoading)

            //ввод пароля
            SecureField(Localization.text("password"), text: $viewModel.password)
                .textFieldStyle(RoundedBorderTextFieldStyle())
                .disabled(viewModel.isLoading)
        }
    }

    //секция регистрации oauth клиента
    private var clientRegistrationSection: some View {
        VStack(spacing: 16) {
            //заголовок шага 2
            Text(Localization.text("step2_title"))
                .font(.headline)
                .foregroundColor(.primary)

            //пояснение к шагу 2
            Text(Localization.text("step2_subtitle"))
                .font(.caption)
                .foregroundColor(.secondary)

            //запускает регистрацию клиента на сервере
            Button(Localization.text("register_client")) {
                Task {
                    await viewModel.registerClient()
                }
            }
            .buttonStyle(.borderedProminent)
            //запрещаем действие без данных или во время загрузки
            .disabled(viewModel.username.isEmpty || viewModel.password.isEmpty || viewModel.isLoading)
        }
        .padding()
        .background(.thinMaterial)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    //секция регистрации пользователя
    private var userRegistrationSection: some View {
        VStack(spacing: 16) {
            //заголовок шага 3
            Text(Localization.text("step3_title"))
                .font(.headline)
                .foregroundColor(.primary)

            //пояснение к шагу 3
            Text(Localization.text("step3_subtitle"))
                .font(.caption)
                .foregroundColor(.secondary)

            //запускает регистрацию пользователя на сервере
            Button(Localization.text("register_user")) {
                Task {
                    await viewModel.registerUser()
                }
            }
            .buttonStyle(.borderedProminent)
            //запрещаем действие без данных или во время загрузки
            .disabled(viewModel.username.isEmpty || viewModel.password.isEmpty || viewModel.isLoading)
        }
        .padding()
        .background(.thinMaterial)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    //секция аутентификации или повторного входа
    private var authenticationSection: some View {
        VStack(spacing: 16) {
            //шаг 4: вход
            Text(Localization.text("step4_title"))
                .font(.headline)
                .foregroundColor(.primary)

            Text(Localization.text("step4_subtitle"))
                .font(.caption)
                .foregroundColor(.secondary)

            //запускает обмен кодов/токенов и вход
            Button(Localization.text("authenticate")) {
                Task {
                    await viewModel.authenticate()
                }
            }
            .buttonStyle(.borderedProminent)
            //вход возможен только после регистрации клиента
            .disabled(viewModel.username.isEmpty || viewModel.password.isEmpty || viewModel.isLoading || viewModel.currentStep < 1)
        }
        .padding()
        .background(.thinMaterial)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    //секция сброса flow и подсказка
    private var resetSection: some View {
        VStack(spacing: 8) {
            //сбрасывает текущий шаг и введенные данные в viewModel
            Button(Localization.text("reset")) {
                viewModel.resetFlow()
            }
            .buttonStyle(.borderless)
            .tint(.blue.opacity(0.65))
            .font(.caption)

            //подсказка
            Text(Localization.text("reset_hint"))
                .font(.caption2)
                .foregroundColor(.secondary)
        }
    }
}
