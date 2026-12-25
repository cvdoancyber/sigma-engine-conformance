# Kết quả

> Tệp này do `sigconf report` sinh ra từ `results/`; đừng sửa tay.

## Pha A — ca kiểm thử hồi quy của SigmaHQ

2.879 luật Windows của SigmaHQ, 474 ca kiểm thử hồi quy trên 474 mẫu EVTX (510 bản ghi). Mỗi ca nói luật R phải khớp mẫu S đúng k lần.

| Engine (chế độ) | Khớp đúng | Khớp, khác số lần | Im lặng | Luật bị từ chối / không nạp |
|---|---|---|---|---|
| pySigma (khung) | 472 | 2 | 0 | 2 |
| rsigma (khung) | 472 | 2 | 0 | 0 |
| sigma-rust (khung) | 466 | 2 | 6 | 17 |
| Zircolite (khung) | 471 | 2 | 1 | 2 |
| Chainsaw (khung) | 464 | 2 | 8 | 45 |
| Hayabusa (khung) | 471 | 2 | 1 | 0 |
| Zircolite (gốc) | 472 | 2 | 0 | 2 |
| Chainsaw (gốc) | 459 | 2 | 13 | 51 |
| Hayabusa (gốc) | 430 | 2 | 42 | 192 |
| Hayabusa (gốc, mọi luật) | 430 | 2 | 42 | 192 |
| rsigma (gốc) | 1 | 0 | 473 | 0 |

**Nguyên nhân của mỗi ca lệch** (tầng đầu tiên giải thích được, theo dữ liệu của chính engine):

| Engine (chế độ) | Tầng: nguyên nhân | Số ca |
|---|---|---|
| pySigma (khung) | Khớp nhưng khác số lần | 2 |
| rsigma (khung) | Khớp nhưng khác số lần | 2 |
| sigma-rust (khung) | L0: engine từ chối luật | 5 |
| sigma-rust (khung) | L3: so khớp | 1 |
| sigma-rust (khung) | Khớp nhưng khác số lần | 2 |
| Zircolite (khung) | L2: engine đổi tên hoặc ánh xạ lại trường JSON | 1 |
| Zircolite (khung) | Khớp nhưng khác số lần | 2 |
| Chainsaw (khung) | L0: engine từ chối luật | 5 |
| Chainsaw (khung) | L3: so khớp | 3 |
| Chainsaw (khung) | Khớp nhưng khác số lần | 2 |
| Hayabusa (khung) | L2: engine đổi tên hoặc ánh xạ lại trường JSON | 1 |
| Hayabusa (khung) | Khớp nhưng khác số lần | 2 |
| Zircolite (gốc) | Khớp nhưng khác số lần | 2 |
| Chainsaw (gốc) | L0: tiêu đề luật nằm trong danh sách loại trừ của tệp ánh xạ | 1 |
| Chainsaw (gốc) | L0: Chainsaw từ chối luật (linter) | 5 |
| Chainsaw (gốc) | L2: trường không có trong tệp ánh xạ | 5 |
| Chainsaw (gốc) | L2: tệp ánh xạ trỏ tới đường dẫn không có trong sự kiện | 2 |
| Chainsaw (gốc) | Khớp nhưng khác số lần | 2 |
| Hayabusa (gốc) | L0: cấu hình luật của Hayabusa tắt luật (exclude/noisy) | 2 |
| Hayabusa (gốc) | L0: bộ chuyển đổi không sinh bản cho Hayabusa | 30 |
| Hayabusa (gốc) | L2/L3: đã chuyển đổi cho đúng kênh, vẫn im lặng | 10 |
| Hayabusa (gốc) | Khớp nhưng khác số lần | 2 |
| Hayabusa (gốc, mọi luật) | L0: cấu hình luật của Hayabusa tắt luật (exclude/noisy) | 2 |
| Hayabusa (gốc, mọi luật) | L0: bộ chuyển đổi không sinh bản cho Hayabusa | 30 |
| Hayabusa (gốc, mọi luật) | L2/L3: đã chuyển đổi cho đúng kênh, vẫn im lặng | 10 |
| Hayabusa (gốc, mọi luật) | Khớp nhưng khác số lần | 2 |
| rsigma (gốc) | L2: EVTX được đọc ở dạng lồng Event.EventData.* | 473 |

![Pha A](figures/fig1_regression.png)

## Pha B — bộ ca sinh từ đặc tả

113 ca (mỗi ca một luật và một sự kiện), 98 ca có đáp án do đặc tả Sigma quyết định, 15 ca mở (đặc tả không nói rõ). Phán quyết chính lấy từ lần chạy riêng từng ca.

| Engine | Đúng | Sai | Từ chối luật | Ca mở: khớp / không khớp / từ chối |
|---|---|---|---|---|
| pySigma | 96 | 2 | 0 | 9 / 5 / 1 |
| sigma-rust | 89 | 4 | 5 | 4 / 11 / 0 |
| rsigma | 97 | 1 | 0 | 10 / 5 / 0 |
| Zircolite | 98 | 0 | 0 | 10 / 5 / 0 |
| Chainsaw | 62 | 6 | 30 | 5 / 7 / 3 |
| Hayabusa | 93 | 1 | 4 | 11 / 4 / 0 |

**Ca sai đặc tả** (ca tái hiện tối thiểu: thư mục `reproducers/`):

| Ca | Đặc tả quyết định | Đáp án | Engine trả lời sai |
|---|---|---|---|
| [`case.trailing-space`](../reproducers/case.trailing-space/) | R String Wildcard: a value without wildcards is the whole value | không khớp | Hayabusa |
| [`type.int-str`](../reproducers/type.int-str/) | R General: values are strings | khớp | pySigma, sigma-rust, Chainsaw |
| [`type.str-int`](../reproducers/type.str-int/) | R General: values are strings | khớp | Chainsaw |
| [`type.int-leading-zero`](../reproducers/type.int-leading-zero/) | R General: values are strings, so '04688' is not '4688' | không khớp | rsigma |
| [`type.bool-str`](../reproducers/type.bool-str/) | R General: values are strings (a boolean is 'true') | khớp | pySigma, sigma-rust |
| [`type.bool-bool`](../reproducers/type.bool-bool/) | R General: values are strings (a boolean is 'true') | khớp | Chainsaw |
| [`type.str-bool`](../reproducers/type.str-bool/) | R General: values are strings (a boolean is 'true') | khớp | Chainsaw |
| [`type.not-absent`](../reproducers/type.not-absent/) | R Condition: not of a non-matching selection | khớp | Chainsaw |
| [`kw.all-fields`](../reproducers/kw.all-fields/) | R Keywords with \|all (AND) | khớp | sigma-rust |
| [`cond.precedence`](../reproducers/cond.precedence/) | R Condition: and binds tighter than or | khớp | Chainsaw |
| [`cond.them-underscore`](../reproducers/cond.them-underscore/) | R Condition: 1 of them leaves out identifiers starting with _ | không khớp | sigma-rust |

**Ca bị từ chối** (engine báo lỗi hoặc bỏ qua luật):

| Engine | Ca bị từ chối (luật không được nạp) |
|---|---|
| Chainsaw | `case.cased-differs`, `case.cased-same`, `case.cased-contains`, `mod.utf16le-base64offset`, `mod.wide-base64offset`, `mod.re-s`, `mod.re-m`, `mod.cidr-v4-in`, `mod.cidr-v4-out`, `mod.cidr-v4-odd`, `mod.cidr-v6`, `mod.gt-int`, `mod.lte-no`, `mod.exists-yes`, `mod.exists-no`, `mod.exists-false`, `mod.fieldref-eq`, `mod.fieldref-ne`, `mod.neq-yes`, `mod.neq-no`, `kw.whole-value`, `kw.whole-value-case`, `kw.other-field`, `kw.list-or`, `kw.absent`, `kw.all-fields`, `kw.all-no`, `kw.wildcard`, `cond.them-underscore`, `cond.of-wild-start` |
| sigma-rust | `case.re-i`, `mod.re-s`, `mod.re-m`, `mod.neq-yes`, `mod.neq-no` |
| Hayabusa | `cond.1-of-them`, `cond.all-of-them`, `cond.them-underscore`, `cond.of-wild-start` |

**Ca mở mà các engine trả lời khác nhau:**

| Ca mở | Lý do mở | pySigma | sigma-rust | rsigma | Zircolite | Chainsaw | Hayabusa |
|---|---|---|---|---|---|---|---|
| `case.non-ascii` | R General (Unicode case folding not specified) | khớp | khớp | khớp | không khớp | khớp | khớp |
| `mod.gt-str` | M numeric modifiers vs R General (values are strings): a numeric string | từ chối | không khớp | khớp | khớp | từ chối | khớp |
| `type.null-absent` | R Special Field Values: their application depends on the target SIEM system | khớp | không khớp | khớp | khớp | không khớp | khớp |
| `kw.substring` | R Keywords search: substring or whole value not stated (the spec's ' -ExternalUrl ' example implies substring) | khớp | không khớp | khớp | khớp | từ chối | khớp |
| `kw.all-substring` | R Keywords search: substring or whole value not stated (the spec's ' -ExternalUrl ' example implies substring) | khớp | không khớp | khớp | khớp | từ chối | khớp |
| `field.case` | R Fields (field name case not specified) | không khớp | không khớp | không khớp | khớp | không khớp | khớp |
| `field.array-element` | R Maps (a field holding a list of values not specified) | khớp | không khớp | khớp | khớp | khớp | khớp |
| `field.array-all-split` | R Maps + M all (a field holding a list of values not specified) | khớp | không khớp | khớp | khớp | không khớp | khớp |

**Phán quyết phụ thuộc ngữ cảnh** (đổi khi có sự kiện khác cùng tệp):

- `type.int-leading-zero` trên Zircolite: chạy chung cả bộ → khớp; chạy riêng một ca → không khớp.

**Mức phơi nhiễm** — số luật trong 2.879 luật Windows của SigmaHQ mà văn bản luật có đặc điểm dẫn tới một khác biệt ở trên (điều kiện cần, không phải đủ):

| Đặc điểm của luật | Số luật Windows của SigmaHQ | Engine có thể lệch | Ca minh hoạ |
|---|---|---|---|
| có `not` | 750 | Chainsaw (khi trường của bộ lọc vắng mặt) | type.not-absent |
| giá trị số | 402 | pySigma, sigma-rust, Chainsaw (sự kiện giữ số dạng chuỗi); rsigma | type.int-str, type.int-leading-zero |
| tên trường có ký tự không phải chữ/số | 107 | Zircolite, Hayabusa (đầu vào JSON) | pha A |
| trường EVTX kiểu Boolean (Initiated…) | 50 | Chainsaw | type.str-bool |
| keyword | 17 | Chainsaw (từ chối), sigma-rust (chỉ khớp cả giá trị) | kw.* |
| giá trị boolean | 4 | pySigma, sigma-rust, Chainsaw | type.bool-* |
| `and` và `or` cùng cấp, không ngoặc | 2 | Chainsaw | cond.precedence |

![Pha B](figures/fig2_conformance.png)

## Pha C — kho EVTX tấn công công khai

597 tệp EVTX khác nhau (280 bản trùng SHA-256 đã bỏ), 77.209 bản ghi (Yamato-Security_hayabusa-sample-evtx: 47.685, sbousseaden_EVTX-ATTACK-SAMPLES: 29.524); 2.879 luật Windows của SigmaHQ. Tham chiếu là các cảnh báo mà pySigma (khung) và rsigma (khung), hai cài đặt độc lập, cùng báo: 7.694 cảnh báo trên 510 luật; 17 cảnh báo chỉ một trong hai báo được tách riêng (tranh chấp). Bỏ qua: rsigma/native (pha A cho thấy chế độ này không khớp luật SigmaHQ trên EVTX).

| Engine (chế độ) | Cảnh báo | Trong tham chiếu | Thiếu | Thừa | Tranh chấp | Độ phủ | Luật kích hoạt |
|---|---|---|---|---|---|---|---|
| pySigma (khung) | 7.694 | 7.694 | 0 | 0 | 0 | 100,0% | 510 |
| rsigma (khung) | 7.711 | 7.694 | 0 | 0 | 17 | 100,0% | 514 |
| sigma-rust (khung) | 8.187 | 7.612 | 82 | 575 | 0 | 98,9% | 505 |
| Zircolite (khung) | 6.969 | 6.948 | 746 | 4 | 17 | 90,3% | 493 |
| Chainsaw (khung) | 7.060 | 7.057 | 637 | 3 | 0 | 91,7% | 495 |
| Hayabusa (khung) | 7.009 | 6.948 | 746 | 44 | 17 | 90,3% | 491 |
| Zircolite (gốc) | 6.516 | 6.492 | 1.202 | 7 | 17 | 84,4% | 473 |
| Chainsaw (gốc) | 6.362 | 6.329 | 1.365 | 31 | 2 | 82,3% | 455 |
| Hayabusa (gốc) | 7.498 | 6.962 | 732 | 525 | 11 | 90,5% | 481 |
| Hayabusa (gốc, mọi luật) | 7.576 | 6.965 | 729 | 600 | 11 | 90,5% | 484 |

**Lệch khỏi tham chiếu theo tầng** (L0: luật không được nạp; L1/L2: chế độ gốc lệch nhưng chế độ khung của cùng engine khớp tham chiếu; L2 ở chế độ khung: engine đổi tên hoặc ánh xạ lại một trường của sự kiện JSON mà luật dùng; L1-L3: chưa tách được vì chế độ khung không thấy trường đó; L3: chế độ khung cũng lệch):

| Engine (chế độ) | Luật lệch (L0) | Luật lệch (L1/L2) | Luật lệch (L2) | Luật lệch (L1-L3) | Luật lệch (L3) | Cảnh báo lệch (L0) | Cảnh báo lệch (L1/L2) | Cảnh báo lệch (L2) | Cảnh báo lệch (L1-L3) | Cảnh báo lệch (L3) |
|---|---|---|---|---|---|---|---|---|---|---|
| pySigma (khung) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| rsigma (khung) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| sigma-rust (khung) | 4 | 0 | 0 | 0 | 20 | 35 | 0 | 0 | 0 | 622 |
| Zircolite (khung) | 0 | 0 | 24 | 0 | 3 | 0 | 0 | 746 | 0 | 4 |
| Chainsaw (khung) | 7 | 0 | 0 | 0 | 18 | 134 | 0 | 0 | 0 | 506 |
| Hayabusa (khung) | 0 | 0 | 24 | 0 | 2 | 0 | 0 | 746 | 0 | 44 |
| Zircolite (gốc) | 0 | 116 | 0 | 0 | 0 | 0 | 1.209 | 0 | 0 | 0 |
| Chainsaw (gốc) | 8 | 92 | 0 | 0 | 14 | 151 | 744 | 0 | 0 | 501 |
| Hayabusa (gốc) | 43 | 48 | 0 | 5 | 2 | 593 | 600 | 0 | 20 | 44 |
| Hayabusa (gốc, mọi luật) | 43 | 49 | 0 | 6 | 2 | 593 | 600 | 0 | 92 | 44 |

![Pha C](figures/fig3_corpora.png)
