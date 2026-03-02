import Foundation

//этот класс нужен, чтобы достать данные из JWT access token без проверки подписи
//нам надо вытащить exp и посчитать, когда истекает токен, чтобы показать таймер на экране профиля
final class JWTDecoder {
    
    //берёт JWT, вытаскивает из него payload, декодит base64url и возвращает json как словарь
    static func decodePayload(_ token: String) -> [String: Any]? {
        let segments = token.split(separator: ".")
        guard segments.count >= 2 else {
            return nil
        }
        
        let payload = String(segments[1])
        guard let data = base64URLDecode(payload) else {
            return nil
        }
        
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    //достаёт exp из payload и превращает его в Date
    static func expirationDate(_ token: String) -> Date? {
        guard let payload = decodePayload(token), let exp = payload["exp"] as? Double else {
            return nil
        }
        
        return Date(timeIntervalSince1970: exp)
    }

    //декодит base64url строку в обычные Data
    private static func base64URLDecode(_ value: String) -> Data? {
        var base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        
        let padding = 4 - base64.count % 4
        if padding < 4 {
            base64 += String(repeating: "=", count: padding)
        }
        
        return Data(base64Encoded: base64)
    }
}
