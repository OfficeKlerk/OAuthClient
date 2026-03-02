import SwiftUI

//горизонтальная строка для отображения пар данных
struct InfoRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack {
            Text(label)
                .font(.subheadline)
                .foregroundColor(.secondary)
                .frame(width: 110, alignment: .leading)

            Text(value)
                .font(.subheadline)
                .foregroundColor(.primary)
                .textSelection(.enabled)

            Spacer()
        }
    }
}
