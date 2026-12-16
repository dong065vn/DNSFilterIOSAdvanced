# DNS Filter for iOS · v2.1

## Mới trong v2.1: bộ lọc cục bộ (thử nghiệm)

Chọn **Cục bộ** hoặc **AdGuard Home** ở đầu các tab Bảo vệ, Bộ lọc, Quy tắc, Thống kê. Native DNS (DoH/DoT) vẫn ở tab DNS. Chế độ Cục bộ không cần máy chủ riêng: một Packet Tunnel extension (`DNSFilterTunnel`) nhận truy vấn DNS của iPhone, lọc trên máy rồi chuyển phần còn lại đến DoH (mặc định `https://1.1.1.1/dns-query`).

- Thêm bộ lọc bằng URL HTTPS (không chuyển hướng) hoặc nhập tập tin `.txt` / `.hosts`; bật/tắt từng danh sách.
- Cú pháp: tên miền thuần, hosts, `||domain^`, `@@||domain^`. Quy tắc có modifier, wildcard, cosmetic bị bỏ qua và được đếm riêng.
- Blacklist, whitelist (ưu tiên), loại trùng, tự cập nhật 6/12/24 giờ, cache trên máy.
- Nhật ký 300 truy vấn gần nhất; tổng truy vấn, số bị chặn, tỷ lệ chặn, số lỗi.

Thống kê ở chế độ AdGuard Home lấy từ `GET /control/stats` của máy chủ (số của mọi thiết bị dùng máy chủ), xuất được CSV.

**Điều kiện chạy:** app và extension phải được ký với `packet-tunnel-provider` và cùng App Group `group.<bundle id>`. Apple ID miễn phí qua Sideloadly/AltStore thường không cấp các quyền này; cần tài khoản Apple Developer trả phí (hoặc cách ký khác cấp đúng quyền). IPA unsigned build được không có nghĩa là VPN sẽ chạy. Với một file p12 và một provisioning profile, dùng `bash scripts/build-p12.sh` (Bitrise: workflow `signed-ipa` trong `bitrise.yml`, tải p12 + profile ở tab Code Signing, hoặc tạo 3 secret `P12_BASE64`, `P12_PASSWORD`, `PROFILE_BASE64` để `scripts/setup-signing.sh` giải mã). Không commit p12 hay profile vào git. Trong app, mục “Xem quyền của bản ký” cho biết cách ký hiện tại đã cấp hay còn thiếu quyền nào. Bản build “unsigned” được ký ad-hoc kèm entitlements để công cụ ký lại biết cần xin quyền gì. Apple cũng không khuyến nghị Packet Tunnel cho việc chặn DNS toàn hệ thống.

Các mục bên dưới mô tả phần Native DNS và AdGuard Home; những câu "không lọc offline / không VPN / không tải filter về máy" chỉ áp dụng cho hai chế độ đó.

Project SwiftUI độc lập, giao diện tiếng Việt, iOS/iPadOS 16+, Xcode 16 trở lên. Không phải ứng dụng chính thức của AdGuard.

**Trạng thái bản này:** đã cập nhật mã nguồn, cấu trúc Xcode, test Swift và workflow. Máy làm việc hiện tại chạy Linux không có Swift/Xcode/iOS SDK, nên chỉ kiểm tra tĩnh file, script, cấu trúc project và ZIP. Chưa chạy unit test Swift, chưa build/ ký IPA và chưa kiểm thử trên iPhone hoặc với AdGuard Home thực tế. Workflow macOS sẽ chạy unit test trước khi compile. Không có IPA sẵn trong ZIP.

## 1. Hai chế độ DNS (cần hiểu sự khác nhau)

| Chế độ | Máy chủ DNS | Bộ lọc |
|---|---|---|
| Sẵn dùng | AdGuard DNS hoặc AdGuard Family công cộng | Bộ lọc do AdGuard cập nhật. Không thêm URL tùy chỉnh từ app được. |
| Nâng cao | AdGuard Home do chính bạn quản trị, có HTTPS/DoH | Thêm nhiều danh sách DNS, tắt/bật từng danh sách, whitelist, rule domain và cập nhật qua API. |

App **không phải trình lọc DNS offline** và không giả lập hỗ trợ nhiều bộ lọc công cộng. Để nhiều danh sách thực sự chặn DNS trên iPhone, phải kết nối AdGuard Home và đặt endpoint DoH của **cùng server** trong tab DNS, lưu và chọn cấu hình trong iOS.

## 2. Chức năng v2.0

### Tab DNS

- AdGuard DNS, AdGuard Family (thêm lọc nội dung người lớn / Safe Search khi được hỗ trợ), hoặc URL DoH HTTPS riêng.
- Lưu/gỡ cấu hình do app quản lý bằng API native NetworkExtension/NEDNSSettingsManager.
- Đọc trạng thái cấu hình; iOS cần người dùng chọn DNS trong Cài đặt.
- Kiểm tra endpoint bằng một truy vấn DoH chuẩn RFC 8484 tới example.com; hiển thị thời gian phản hồi, RCODE và số bản ghi. Đây là phép đo một request HTTPS (có thể gồm kết nối và TLS), không phải benchmark tốc độ toàn máy hoặc xác nhận DNS iOS đã đổi.
- Xuất profile .mobileconfig để cài thủ công.

### Tab Bộ lọc (AdGuard Home)

1. Nhập URL quản trị HTTPS, ví dụ `https://dns.example.com` (URL gốc hoặc prefix reverse proxy; **không** thêm /control hay /dns-query), tên đăng nhập và mật khẩu của server bạn quản trị.
2. Nhấn kết nối. App dùng API REST chính thức với Basic Auth trong kết nối HTTPS. TLS được kiểm tra bình thường; không cho phép HTTP/redirect hoặc bỏ qua chứng chỉ.
3. Sau khi kết nối: xem trạng thái lọc chung, số list bật, số quy tắc do máy chủ báo (tổng, có thể có quy tắc trùng), lịch cập nhật và thời điểm đồng bộ.
4. Thêm các DNS blocklist gợi ý hoặc URL tùy chỉnh; có hỗ trợ URL allowlist. Thêm nhiều list và bật/tắt độc lập; tìm kiếm/tắt/gỡ từng danh sách. 
5. Đồng bộ hoặc yêu cầu server cập nhật danh sách (không force); server tự vận hành lịch cập nhật khi app đóng.
6. Nếu lọc chung đang tắt, có thể bật lại bằng nút ở phần Tổng quan; khi thay đổi cần xác nhận, vì áp dụng cho các client khác dùng máy chủ. Giữ nguyên khoảng cập nhật hiện có.
7. Chú ý tránh bật các biến thể trùng nhau (OISD Small/Big, HaGeZi Light/Normal), nên khởi đầu một list nhẹ và bổ sung khi cần.

Danh sách tích hợp sẵn (không nhúng file filter vào IPA):

| Bộ lọc | URL |
|---|---|
| AdGuard DNS Filter | https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt |
| OISD Small | https://small.oisd.nl |
| OISD Big | https://big.oisd.nl |
| HaGeZi Multi Light | https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt |
| HaGeZi Multi Normal | https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt |

Chỉ thêm các nguồn DNS đáng tin cậy, không dùng list trình duyệt chỉ chứa CSS/JavaScript. Server thực hiện tải và parse các quy tắc tương thích. Nếu bị chặn nhầm, tắt danh sách mới hoặc thêm rule ngoại lệ. Không bật cả 5 list mặc định.

### Tab Quy tắc

- Thêm rule cho phép `@@||example.com^` hoặc rule chặn `||example.com^` áp dụng domain và subdomain. Kiểm tra domain hợp lệ và trùng rule; báo nếu quy tắc đối nghịch đã tồn tại.
- Gỡ quy tắc domain đơn giản; những rule nâng cao, comment và ngoại lệ khác vẫn được giữ nguyên.
- GET trạng thái mới ngay trước POST /filtering/set_rules; nếu API không trả user_rules thì khóa chỉnh sửa. AdGuard Home thay toàn bộ user_rules bằng API này; không có đồng bộ atomic giữa nhiều quản trị viên, vì vậy không chỉnh sửa đồng thời ở hai thiết bị.
- Kiểm tra domain A/AAAA bằng `/control/filtering/check_host`, xem lý do/quy tắc server trả về. Không tải nhật ký DNS, không quét hay kiểm tra lỗ hổng mạng. Kết quả là đánh giá quy tắc chung; không chứng minh DNS thực tế đã định tuyến qua server, và không có client context cụ thể.

## 3. Hiệu năng và bảo mật

- **Data plane:** resolver DoH native iOS → DNS server, không VPN tunnel, không packet processing trong app, không nạp hàng trăm nghìn quy tắc vào RAM iPhone.
- **Control plane:** URLSession tái sử dụng theo phiên kết nối; không lưu HTTP cache/response hoặc cookie xuống đĩa, không tự theo redirect. Chỉ đọc metadata, giới hạn 2 MiB phản hồi API theo streaming, 64 KiB cho phép đo DoH; timeout kết nối và tài nguyên.
- Cache metadata trong RAM 60 giây; tránh refresh trùng khi chuyển tab; nút đồng bộ bỏ qua cache; trước các mutation (chỉnh server) luôn tải trạng thái mới. Nếu mất kết nối sau khi sửa, hiển thị dữ liệu cũ và yêu cầu đồng bộ lại, không giả định thao tác thất bại/đã rollback.
- Không vòng lặp polling, không background VPN, không telemetry và không tải filter về máy. Danh sách lớn, cache DNS và lịch tải/upstream thuộc về AdGuard Home. Release build bật whole-module optimization và dead code stripping, không có thư viện thứ ba trong binary.
- Mật khẩu quản trị mặc định chỉ ở SecureField/phiên kết nối; tùy chọn lưu Keychain device-only, account theo server và user, có nút xóa. Không gửi credential sang server khác qua redirect. URL/tên đăng nhập không bí mật được lưu để sử dụng lần sau. Nếu endpoint DoH chứa client ID riêng, bảo vệ profile khi chia sẻ.
- Chỉ cấp quyền truy cập quản trị cho người tin cậy; giữ admin interface trên mạng riêng hoặc đường hầm quản trị của bạn, không để giao diện quản trị công khai. Dùng HTTPS chứng chỉ hợp lệ. Không mở resolver công khai cho toàn Internet.
- Chưa có số đo pin/RAM/tốc độ thực tế: cần dùng Instruments/thiết bị để benchmark; tối ưu ở mức kiến trúc/build, không cam kết tỷ lệ cải thiện định lượng.

## 4. Chuẩn bị máy chủ nâng cao

Nếu đã có AdGuard Home, bật HTTPS và DoH theo https://github.com/AdguardTeam/AdGuardHome/wiki/Encryption. Tạo URL quản trị HTTPS trong mạng riêng, kiểm tra chứng chỉ và quyền. Giữ endpoint DoH hoạt động trên các mạng mà iPhone cần dùng; nếu chỉ có LAN, khi ra khỏi mạng sẽ không dùng được trừ khi có kết nối riêng phù hợp. Không mở port quản trị ra Internet.

Trong app:
- Tab Bộ lọc: kết nối `https://dns.example.com` với tài khoản server của bạn.
- Thêm một hoặc nhiều danh sách, kiểm tra lọc đã bật.
- Tab DNS: chọn DNS riêng, nhập endpoint DoH được server cung cấp (ví dụ `https://dns.example.com/dns-query`, có thể khác tùy thiết lập).
- Kiểm tra endpoint → Lưu cấu hình DNS → vào Cài đặt iOS chọn DNS Filter.
- Kiểm tra tại https://adguard.com/en/test.html và thử tên miền bình thường; lưu ý kết quả trang kiểm tra chỉ phản ánh công cụ tương ứng.

## 5. Dùng ngay không cần IPA

File `AdGuardDNS.mobileconfig` vẫn là cấu hình DNS công cộng mặc định của AdGuard. Mở trên iPhone qua nguồn tin cậy rồi vào Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị, cài profile. Có thể gỡ bất cứ lúc nào; profile chưa ký nên iOS có thể cảnh báo. Profile không chứa MDM, VPN, chứng chỉ CA hay khóa gỡ bỏ. Kiểu profile DNS truyền thống bị đánh dấu deprecated từ iOS 27; khả năng cài phụ thuộc phiên bản iOS.

## 6. Build bằng Mac/Xcode

1. Mở `DNSFilter.xcodeproj`.
2. Target DNSFilter → Signing & Capabilities → chọn Team Apple Developer, đổi Bundle Identifier thành ID duy nhất của bạn và bật Network Extensions → DNS Settings. Entitlement `dns-settings` đã khai báo sẵn; provisioning profile thực tế phải được Apple cấp quyền này. Tài khoản Personal Team có thể không hỗ trợ capability; khi đó không thể dùng tính năng native DNS settings, dùng profile cài trực tiếp.
3. Kết nối iPhone đã được đăng ký, chọn thiết bị và Run. Khi iOS yêu cầu Developer Mode, bật theo hướng dẫn Apple.
4. Kiểm thử Core (không cần server, không gửi mạng, chỉ dùng mock):

```bash
swift test
```

5. Build IPA đã ký development (cần certificate và provisioning profile phù hợp với thiết bị):

```bash
TEAM_ID=YOUR_TEAM_ID BUNDLE_ID=your.unique.bundle.id bash scripts/build-signed.sh
```

Kết quả nếu thành công: `dist/DNSFilter-signed.ipa`. Chỉ cài được trên thiết bị được provisioning profile cho phép. Hoặc dùng Archive / Distribute App của Xcode cho mục đích phân phối được phép. Không gửi Apple ID, password, khóa riêng/chứng chỉ cho người khác.

## 7. Build IPA từ Windows/GitHub Actions

- Giải nén, tạo repo GitHub riêng và push nội dung thư mục DNSFilterIOS (bao gồm .github).

```bash
git init
git add .
git commit -m "DNS Filter v2.0"
git branch -M main
git remote add origin YOUR_REPOSITORY_URL
git push -u origin main
```

- Actions → Build unsigned iOS IPA → Run workflow.
- Workflow macOS chạy `swift test` (Core), compile Release cho iphoneos, đóng gói IPA unsigned và kiểm tra ZIP.
- Tải artifact DNSFilter-unsigned-IPA, giải nén lấy `DNSFilter-unsigned.ipa`.

IPA đó **chưa được ký**, không cài trực tiếp trên iPhone; phải ký với entitlement DNS Settings và provisioning profile đúng của Apple. Workflow không truy cập secret, chỉ chạy khi được kích hoạt thủ công. Nếu test hoặc build thất bại, xem log; chưa có kết quả compile từ môi trường hiện tại.

### Sửa lỗi compile trong Codemagic

- Target `DNSFilter` đã thêm `Views/ProtectionStatusView.swift` và `Views/StatsView.swift` vào Compile Sources.
- Giữ một bộ khai báo `ProtectionLevel`, `QuickRule`, `availableQuickRules` trong `ProtectionStatusView.swift`; bỏ bản trùng trong `FilterManager.swift`.
- `activeFiltersCount` và `totalFiltersCount` lấy trực tiếp từ `snapshot`, không gán vào thuộc tính chỉ đọc.
- Đã kiểm tra tĩnh cú pháp/cấu trúc project, nguồn của target và các khai báo trên. Chưa xác minh compile hoặc giao diện iOS vì máy hiện tại không có Swift/Xcode/iOS SDK.
- Push thay đổi rồi chạy lại workflow `unsigned-ipa` trong Codemagic (`bash scripts/build-unsigned.sh`). Build thành công mới tạo `dist/DNSFilter-unsigned.ipa`; file vẫn cần ký trước khi cài.

## 8. Checklist nghiệm thu trên thiết bị thực tế

- Dùng AdGuard DNS công cộng, lưu, chọn trong Cài đặt; thử Wi-Fi/cellular. Đảm bảo DNS bình thường và có thể gỡ.
- Kiểm tra DoH nhanh: hợp lệ / URL không hợp lệ / DNS không trả đúng MIME / timeout.
- Kết nối AdGuard Home qua HTTPS với tài khoản đúng/sai; xác minh app từ chối HTTP, chứng chỉ không tin cậy, redirect. Thử xóa Keychain.
- Thêm 2 danh sách phù hợp; đồng bộ, bật/tắt/gỡ một list; test duplicate và danh sách tùy chỉnh.
- Thêm rule chặn một tên miền kiểm thử, kiểm tra API rồi dùng iPhone truy vấn; gỡ rule, thêm ngoại lệ; đảm bảo comment/rule nâng cao còn nguyên.
- Mất mạng trong lúc cập nhật: UI phải báo stale, chặn mutation mới cho tới khi đồng bộ lại.
- Kiểm tra hạn mức RAM, disk, năng lượng và latency với Instruments; so sánh cùng server/mạng, cùng phiên bản iOS.

## 9. Cấu trúc và tài liệu

- `DNSFilter/DNSFilterApp.swift`: UI DNS, profile, native DNS management.
- `DNSFilter/FilterManager.swift`: UI quản lý, cache phiên, Keychain, đồng bộ/mutation.
- `DNSFilter/Core/FilterCore.swift`: models, validation, API client, mockable transport và phép đo DoH.
- `Tests/DNSFilterCoreTests/FilterCoreTests.swift`: unit test offline cho Core.
- `Package.swift`: SwiftPM chạy bộ test không cần app.
- `.github/workflows/build-ipa.yml`: test + build unsigned.
- API schema: https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml
- DNS Settings API: https://developer.apple.com/documentation/networkextension/dns-settings
- Quyền Network Extensions: https://developer.apple.com/documentation/xcode/configuring-network-extensions
- AdGuard DNS filter: https://github.com/AdguardTeam/AdGuardSDNSFilter
- AdGuard public DNS: https://adguard-dns.io/en/public-dns.html
- OISD: https://oisd.nl/setup/adguardhome
- HaGeZi: https://github.com/hagezi/dns-blocklists
- DNS-over-HTTPS: https://www.rfc-editor.org/rfc/rfc8484

Không chứa bản sao filter hoặc tài sản thương hiệu của các nhà cung cấp; chỉ có liên kết đến bộ lọc và dịch vụ DNS công khai.
