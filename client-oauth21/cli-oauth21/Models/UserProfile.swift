//
//  UserProfile.swift
//  cli-oauth21
//
import Foundation

//структура чтобы хранить и парсить данные пользователя, которые приходят с сервера по /userinfo
//сервер возвращает JSON, а мы декодим его в эту структуру через Codable и потом показываем данные на экране профиля
struct UserProfile: Codable, Equatable {
    let sub: String?     //идентификатор пользователя
    let name: String?
    let email: String?
    let updatedAt: Int?  //время последнего обновления данных

    //нужен, потому что updated_at в ответе сервера у нас называется updatedAt
    enum CodingKeys: String, CodingKey {
        case sub
        case name
        case email
        case updatedAt = "updated_at"
    }
}
