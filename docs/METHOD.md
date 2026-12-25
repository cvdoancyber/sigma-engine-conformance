# Phương pháp

## 1. Engine và cấu hình

| Engine | Phiên bản | Chế độ gốc (engine tự đọc EVTX) | Chế độ khung (sự kiện phẳng, JSON) |
|---|---|---|---|
| Chainsaw | 2.18.3, commit `4981182` | `hunt` với `mappings/sigma-event-logs-all.yml` | `hunt` trên mảng JSON, tệp ánh xạ giữ nguyên tên trường |
| Hayabusa | 4.5.2, commit `0a67b71` | `dfir-timeline` trên luật SigmaHQ đã qua sigma-to-hayabusa-converter (`d82422d`), cấu hình hayabusa-rules (`259081a`); thêm một lần với mọi luật (noisy, deprecated, unsupported, SACL) | `dfir-timeline -J` với luật Sigma nguyên bản |
| Zircolite | 4.11.0, commit `b5e15df` | pipeline `sysmon` + `windows-logsources` (pySigma-backend-sqlite 2.4.0) | `-j`, không pipeline |
| rsigma | rsigma-cli 0.31.0 (PyPI) | `engine eval -p sysmon` từng tệp EVTX | `engine eval` trên NDJSON |
| sigma-rust | 0.7.0 (crates.io) | — (thư viện) | chương trình chạy riêng `engines/sigma-rust-runner` |
| pySigma | 2.5.0, `sigma.matching.SigmaRuleMatcher` | — (thư viện) | chương trình chạy trong `engines/__init__.py` |

Mỗi engine dùng cấu hình mà tài liệu của chính nó khuyến nghị cho luật SigmaHQ trên log Windows. Hayabusa cần
rustc 1.99 chỉ vì một phụ thuộc (ys-e01-parser) gọi `Option::map_or_default`; bản dựng ở đây viết lại đúng biểu thức
đó thành `map_or(Default::default(), …)` (xem `scripts/build_engines.sh`). evtx-sigma-checker của Nextron — engine
SigmaHQ dùng trong CI — không có mã nguồn công khai và không tải được trong môi trường nghiên cứu, nên không nằm
trong số engine được đo.

Hai điều chỉnh để đo đúng:

- **Zircolite bỏ luật trùng SQL.** Trước khi chạy, Zircolite chỉ giữ một luật cho mỗi văn bản SQL (`rules.py`), nên
  cảnh báo của luật bị bỏ được ghi cho luật còn lại. Adapter lưu bộ luật đã chuyển đổi (`-sr`) và gán mỗi cảnh báo
  cho mọi luật có cùng SQL: các luật đó cho cùng phán quyết theo cấu trúc.
- **Luật Hayabusa tự tắt.** Bản chuyển đổi nằm trong `config/exclude_rules.txt` của hayabusa-rules (Hayabusa thay bằng luật riêng) hoặc `noisy_rules.txt` (khi chưa bật luật ồn) được tính là không nạp (L0).
- **Hayabusa đọc JSON.** Bộ đọc JSON của Hayabusa bỏ bản ghi không có `Channel`, lấy số bản ghi từ `RecordNumber` và
  thời gian từ `@timestamp`; adapter thêm ba trường đó (giữ `Channel` thật nếu có).

## 2. Sự kiện và định tuyến

`evtxflat.flatten` làm phẳng bản ghi EVTX theo quy ước luật SigmaHQ: mọi trường EventData/UserData dưới tên của nó
(tên có dấu cách có thêm bản không dấu cách), cùng `EventID`, `Channel`, `Provider_Name`, `Computer`,
`EventRecordID`… Giá trị giữ kiểu mà bộ đọc EVTX trả (số nguyên vẫn là số), vì cách so số với chuỗi là một hành vi
đang được kiểm thử.

Ở chế độ khung, định tuyến nguồn log theo `tests/thor.yml` của SigmaHQ — cấu hình mà CI của SigmaHQ dùng cho mẫu
hồi quy: một mục category (vd. `process_creation` với `EventID: 1`) nối tới mục service (kênh
`Microsoft-Windows-Sysmon/Operational`), kèm ánh xạ trường (vd. `Image` → `NewProcessName` cho Security 4688).
Luật chỉ có `product` nhận mọi sự kiện. Thư viện không đọc `logsource` (sigma-rust, pySigma) nhận đúng các cặp
(luật, sự kiện) định tuyến cho phép; engine tự chạy mọi luật trên mọi sự kiện (rsigma, Zircolite, Chainsaw,
Hayabusa ở chế độ khung) được lọc lại theo cùng các cặp.

## 3. Pha A — ca hồi quy của SigmaHQ

Mỗi `info.yml` trong `regression_data/` nói luật R phải khớp mẫu S đúng k lần (k = 1 với hầu hết ca). Mọi engine,
cả hai chế độ, chạy trên mọi mẫu với toàn bộ 2.879 luật Windows (không deprecated, không unsupported, không
correlation). Mỗi ca được chấm: khớp đúng (k lần), khớp khác số lần, im lặng.

Mỗi ca lệch được quy về tầng đầu tiên giải thích được, theo dữ liệu của chính engine:

- **L0 nạp luật**: Chainsaw — `chainsaw lint` báo lỗi hoặc tiêu đề luật nằm trong danh sách `exclusions` của tệp
  ánh xạ; Hayabusa — bộ chuyển đổi không sinh bản nào (lý do lấy từ nhật ký bộ chuyển đổi); sigma-rust, pySigma,
  rsigma — engine báo lỗi khi nạp luật.
- **L1 nguồn log**: Chainsaw — điều kiện `preconditions` của tệp ánh xạ loại sự kiện của mẫu; Hayabusa — bộ chuyển
  đổi chỉ sinh bản cho kênh khác kênh của mẫu.
- **L2 ánh xạ trường**: Chainsaw — luật dùng trường không có trong tệp ánh xạ; rsigma gốc — EVTX được đọc ở dạng
  lồng `Event.EventData.*`, nên tên trường phẳng của SigmaHQ không tìm thấy.
- **L3 so khớp**: luật được nạp, áp đúng sự kiện và đúng trường mà vẫn cho phán quyết khác.

## 4. Pha B — bộ ca sinh từ đặc tả

`src/sigconf/suite.py` có 113 ca; mỗi ca là một luật và một sự kiện, cùng đoạn đặc tả quyết định nó: `R` là
sigma-rules-specification, `M` là phụ lục modifier v2.1.0. Ca **có đáp án** khi đặc tả nói rõ (ví dụ "All values
are treated as case-insensitive strings", bảng độ ưu tiên toán tử, quy tắc ký tự thoát). Ca **mở** khi đặc tả để
ngỏ, với lý do ghi trong ca: giá trị `null` và chuỗi rỗng ("depends on the target SIEM"), keyword phải khớp cả giá
trị hay chỉ một phần, so sánh số với chuỗi số, chữ hoa thường ngoài ASCII, tên trường khác hoa thường.

Năm ca được thêm sau khi dữ liệu thật cho thấy hiện tượng: `type.bool-bool` và `type.str-bool` (pha A: trường EVTX kiểu Boolean như `Initiated`), `field.array-element` và `field.array-all-split` (pha A: trường mang danh sách giá trị), `case.trailing-space` (pha C: Windows ghi `LogonProcessName` của sự kiện 4624 là `'NtLmSsp '`, có dấu cách cuối); cùng lúc, `type.bool-str` và `type.int-leading-zero` được chuyển từ ca mở sang ca có đáp án, vì cùng câu "All values are treated as case-insensitive strings" đã quyết định `type.int-str`.

Mỗi ca chạy **riêng** (một luật, một sự kiện cho mỗi tiến trình engine) — đó là phán quyết chính; cả bộ cũng chạy
**chung** một lần, và ca nào đổi phán quyết giữa hai cách chạy được báo là phụ thuộc ngữ cảnh. Phán quyết của một
engine trên một ca là `match`, `no-match` hoặc `error` (engine từ chối hoặc bỏ qua luật). Với mọi ca mà các engine
không cùng phán quyết hoặc có engine sai đáp án, `reproducers/<ca>/` chứa `rule.yml`, `event.json` và
`verdicts.yml`.

## 5. Pha C — kho EVTX tấn công

Hai kho (EVTX-ATTACK-SAMPLES và hayabusa-sample-evtx) được gộp và bỏ tệp trùng SHA-256 (giữ đường dẫn đầu tiên theo
thứ tự sắp xếp). Mọi chế độ trừ rsigma gốc (pha A cho thấy chế độ này không khớp luật SigmaHQ trên EVTX) chạy với
toàn bộ luật Windows. Cảnh báo là cặp (luật, tệp, EventRecordID).

Không có đáp án đúng trên dữ liệu thực, nên **tham chiếu** là các cảnh báo mà hai cài đặt độc lập — pySigma
(Python) và rsigma (Rust), cả hai ở chế độ khung — cùng báo; cảnh báo chỉ một trong hai báo là **tranh chấp** và
được tách riêng. Với mỗi chế độ: Jaccard với mọi chế độ khác, độ phủ (phần tham chiếu mà chế độ đó báo), cảnh báo
thừa. Mỗi luật mà một chế độ lệch tham chiếu được quy tầng:

- **L0**: engine từ chối luật (lỗi nạp, linter, danh sách loại trừ, không có bản chuyển đổi);
- **L1/L2**: chế độ gốc lệch nhưng chế độ khung của cùng engine khớp tham chiếu trên luật đó — khác biệt nằm ở cách
  engine tự xử lý nguồn log và tên trường;
- **L3**: chế độ khung cũng lệch — khác biệt nằm ở so khớp.

## 6. Tái lập

`data/sources.lock` ghim mọi commit và phiên bản. `scripts/fetch_data.sh` lấy SigmaHQ, đặc tả và hai kho EVTX;
`scripts/build_engines.sh` dựng các engine; `make phase-a phase-b phase-c report` chạy lại toàn bộ. Kết quả
(`results/`, `reproducers/`) được sắp xếp và không chứa đường dẫn máy; CI chạy lại cả ba pha từ đầu và yêu cầu
kết quả giống từng byte.

## 7. Giới hạn

- **Định tuyến của chế độ khung là một lựa chọn.** Cấu hình THOR là cấu hình của CI SigmaHQ, không phải chân lý; một
  luật lệch ở chế độ gốc nhưng khớp ở chế độ khung được quy về L1/L2 *so với* cấu hình đó.
- **Tham chiếu của pha C không phải đáp án đúng.** pySigma và rsigma có thể cùng sai; pha B cho thấy chúng sai ở đâu
  trên các ca có đáp án.
- **Trường phụ.** Adapter thêm trường sổ sách (số dòng, thời gian, kênh) vào sự kiện ở chế độ khung; giá trị của
  chúng không chứa chuỗi nào mà ca kiểm thử dùng, nhưng engine so khớp keyword trên toàn sự kiện vẫn thấy chúng.
- **Phiên bản.** rsigma được đo ở bản phát hành 0.31.0; tài liệu ở nhánh chính nói bản sau đổi mặc định đọc EVTX
  sang dạng phẳng. Kết quả gắn với các phiên bản đã ghim.
- **Phạm vi.** Chỉ log Windows và luật không correlation; không đo hiệu năng.
