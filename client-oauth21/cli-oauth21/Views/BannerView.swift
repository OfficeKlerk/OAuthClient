import SwiftUI

//баннер с текстом и полупрозрачным фоном
struct BannerView: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.subheadline)
            .padding(.vertical, 10)
            .padding(.horizontal, 14)
            .background(.thinMaterial)
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            .shadow(radius: 10)
            .padding(.top, 12)
            .padding(.horizontal, 12)
    }
}
