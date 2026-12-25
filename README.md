# sigma-engine-conformance

**Cùng luật, cùng bằng chứng, khác kết quả** — kiểm thử vi sai "N+1 phiên bản" sáu engine Sigma: N engine và
chính đặc tả Sigma làm phiên bản thứ N+1.

Sigma hứa "viết một lần, chạy mọi nơi". Kho này kiểm tra lời hứa đó: cùng một luật SigmaHQ, cùng một bản ghi EVTX,
đưa cho Chainsaw, Hayabusa, Zircolite, rsigma, sigma-rust và bộ khớp của pySigma — mỗi engine ở hai chế độ — rồi
quy mọi khác biệt về đúng tầng gây ra nó và rút gọn thành một ca tái hiện tối thiểu.

## Kết quả chính

- **Cùng sự kiện, cùng định tuyến, vẫn khác nhau.** Ở chế độ khung, cả sáu engine khớp đúng 464–472 trên 474 ca
  hồi quy của SigmaHQ, nhưng trên 113 ca sinh từ đặc tả chỉ Zircolite trả lời đúng cả 98 ca có đáp án; Chainsaw đúng
  62, sai 6 và từ chối nạp luật ở 30 ca. Ở 50 ca, các engine trả lời không giống nhau hoặc có engine sai đặc tả; mỗi
  ca có một thư mục tái hiện tối thiểu (một luật, một sự kiện) trong `reproducers/`.
- **Cấu hình gốc là nơi mất nhiều nhất.** Ở chế độ gốc, số ca hồi quy khớp đúng là 472 (Zircolite), 459 (Chainsaw),
  430 (Hayabusa: 30 luật không được bộ chuyển đổi sinh bản, 2 luật bị cấu hình của Hayabusa tắt, 10 luật đã chuyển đổi
  vẫn im lặng) và 1 (rsigma, vì đọc EVTX ở dạng lồng `Event.EventData.*`). Trên 597 tệp EVTX tấn công (77.209 bản
  ghi), độ phủ so với tham chiếu chung của pySigma và rsigma của bốn engine còn lại đi từ 82,3% (Chainsaw gốc) đến
  98,9% (sigma-rust); với Zircolite gốc, cả 1.209 cảnh báo lệch đều do nguồn log hoặc ánh xạ trường, không do so khớp.
- **Chỉ 58% cảnh báo được cả mười cấu hình cùng báo** (5.180 trên 8.891); hệ số Jaccard giữa hai cấu hình bất kỳ
  từ 0,73 đến 0,998.
- **Vài cơ chế gây phần lớn khác biệt so khớp.** Chainsaw coi `not` trên trường vắng mặt là sai (ở chế độ khung chỉ
  báo 25 trong 326 cảnh báo tham chiếu của luật PowerShell non-interactive) và cho `or` ưu tiên hơn `and`; pySigma,
  sigma-rust và Chainsaw so số và boolean theo kiểu thay vì theo chuỗi như đặc tả (402 luật Windows của SigmaHQ có
  giá trị số); sigma-rust không coi `null` là khớp trường vắng mặt, một điểm đặc tả để ngỏ, nên một luật cho 282
  cảnh báo so với 9 cảnh báo tham chiếu. Hayabusa cắt dấu cách cuối giá trị: sai đặc tả, nhưng nhờ vậy bắt được sự
  kiện `'NtLmSsp '` mà luật Pass-the-Hash nhắm tới.
- **Ý nghĩa cho SOC.** Một luật đã kiểm thử trên engine này chưa phải đã kiểm thử trên engine khác. Bộ 113 ca và các
  thư mục tái hiện dùng được làm bộ kiểm thử chấp nhận cho bất kỳ engine Sigma nào; khi đổi engine, nên kiểm tra
  cấu hình nguồn log và ánh xạ trường trước, vì đó là phần lệch lớn nhất.

Bảng dưới đây được sinh từ `results/` (`make report`):

<!-- results:begin -->
| Engine | A: hồi quy, gốc | A: hồi quy, khung | B: đúng / sai / từ chối | C: độ phủ, gốc | C: độ phủ, khung |
|---|---|---|---|---|---|
| pySigma | — | 472/474 | 96 / 2 / 0 | — | 100,0% |
| rsigma | 1/474 | 472/474 | 97 / 1 / 0 | — | 100,0% |
| sigma-rust | — | 466/474 | 89 / 4 / 5 | — | 98,9% |
| Zircolite | 472/474 | 471/474 | 98 / 0 / 0 | 84,4% | 90,3% |
| Chainsaw | 459/474 | 464/474 | 62 / 6 / 30 | 82,3% | 91,7% |
| Hayabusa | 430/474 | 471/474 | 93 / 1 / 4 | 90,5% | 90,3% |

A: số ca kiểm thử hồi quy khớp đúng số lần. B: số ca có đáp án do đặc tả quyết định mà engine trả lời đúng, sai, hoặc từ chối nạp luật. C: phần cảnh báo tham chiếu mà engine cũng báo; tham chiếu là các cảnh báo mà pySigma và rsigma (khung) cùng báo, nên 100% của hai engine này là theo định nghĩa. —: engine không có chế độ đó (thư viện) hoặc chế độ bị bỏ qua ở pha C.
<!-- results:end -->

Chi tiết từng con số: [docs/RESULTS.md](docs/RESULTS.md). Cơ chế của từng khác biệt, chỉ tới dòng mã của engine:
[docs/FINDINGS.md](docs/FINDINGS.md).

## Cách làm

| | Pha A — ca hồi quy | Pha B — ca từ đặc tả | Pha C — kho tấn công |
|---|---|---|---|
| Dữ liệu | 474 ca kiểm thử hồi quy chính thức của SigmaHQ (mẫu EVTX + số lần luật phải khớp) | 113 ca viết từ đặc tả Sigma, mỗi ca một luật, một sự kiện và đoạn đặc tả quyết định nó | EVTX-ATTACK-SAMPLES và hayabusa-sample-evtx: 597 tệp, 77.209 bản ghi |
| Luật | 2.879 luật Windows của SigmaHQ | luật của ca | 2.879 luật Windows của SigmaHQ |
| Đo | số ca khớp đúng số lần | đúng / sai / từ chối so với đặc tả; ca mở được báo riêng | trùng khớp cảnh báo (luật, bản ghi) giữa các chế độ và với tham chiếu |

- **Chế độ gốc**: engine tự đọc EVTX với cấu hình nguồn log và ánh xạ trường mà tài liệu của nó khuyến nghị.
- **Chế độ khung**: mọi engine nhận cùng sự kiện đã làm phẳng và cùng định tuyến nguồn log (cấu hình THOR mà CI của
  SigmaHQ dùng), nên khác biệt còn lại chỉ do nạp luật và so khớp.
- **Tầng nguyên nhân**: L0 nạp luật · L1 nguồn log · L2 ánh xạ trường · L3 so khớp. Mỗi khác biệt được quy về tầng
  đầu tiên giải thích được nó bằng chính dữ liệu của engine (linter, tệp ánh xạ, nhật ký bộ chuyển đổi) và bằng so
  sánh chế độ gốc với chế độ khung của cùng engine.

Phương pháp đầy đủ và giới hạn: [docs/METHOD.md](docs/METHOD.md). Đề cương và tổng quan tài liệu:
[docs/de-cuong-nghien-cuu.md](docs/de-cuong-nghien-cuu.md).

## Engine được đo

| Engine | Phiên bản | Ngôn ngữ |
|---|---|---|
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | 2.18.3 (`4981182`) | Rust |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | 4.5.2 (`0a67b71`) + sigma-to-hayabusa-converter `d82422d` | Rust |
| [Zircolite](https://github.com/wagga40/Zircolite) | 4.11.0 (`b5e15df`), pySigma-backend-sqlite 2.4.0 | Python + SQLite |
| [rsigma](https://github.com/timescale/rsigma) | rsigma-cli 0.31.0 | Rust |
| [sigma-rust](https://github.com/jopohl/sigma-rust) | 0.7.0 | Rust (thư viện) |
| [pySigma](https://github.com/SigmaHQ/pySigma) | 2.5.0, `sigma.matching` | Python (thư viện) |

Mọi commit và phiên bản được ghim trong [data/sources.lock](data/sources.lock).

## Chạy lại

Cần git, Rust 1.97 trở lên, Python 3.11 trở lên và trình biên dịch C.

```sh
make data        # SigmaHQ, đặc tả Sigma, hai kho EVTX ở commit đã ghim
make engines     # dựng sáu engine (khoảng 10 phút)
make phase-a phase-b phase-c
make report      # hình, docs/RESULTS.md và bảng trong README này
make reproduce   # chạy lại ba pha vào thư mục tạm và so với results/
```

CI chạy lại toàn bộ từ đầu ở mỗi lần push và yêu cầu `results/`, `reproducers/`, `docs/RESULTS.md` và bảng trên
giống từng byte.

Kiểm tra engine của chính bạn trên một ca: mỗi thư mục trong [reproducers/](reproducers/) có `rule.yml`,
`event.json` và `verdicts.yml` (phán quyết của sáu engine và đáp án theo đặc tả, nếu có).

## Cấu trúc

```
src/sigconf/          gói Python: adapter engine, làm phẳng EVTX, định tuyến THOR, ba pha, phân tích, báo cáo
  suite.py            113 ca sinh từ đặc tả
  engines/            adapter cho từng engine, hai chế độ
engines/sigma-rust-runner/   chương trình chạy sigma-rust (Rust)
results/              kết quả (CSV, JSON), sinh bởi make phase-a|b|c
reproducers/          ca tái hiện tối thiểu cho mọi khác biệt của pha B
docs/                 đề cương, phương pháp, kết quả, phát hiện, hình
scripts/              lấy dữ liệu, dựng engine
data/                 commit ghim, phiên bản gói Python của engine
```

## Giấy phép

Mã nguồn và các ca kiểm thử: MIT ([LICENSE](LICENSE)). Engine, luật và dữ liệu EVTX không nằm trong kho; giấy
phép của chúng: [NOTICE](NOTICE). Trích dẫn: [CITATION.cff](CITATION.cff).
