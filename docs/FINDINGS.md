# Phát hiện và cơ chế

Mỗi mục dưới đây là một khác biệt có ca tái hiện tối thiểu trong `reproducers/` (một luật, một sự kiện) và một
cơ chế được tìm thấy trong mã nguồn của engine ở commit đã ghim. Số liệu (bao nhiêu ca, bao nhiêu luật SigmaHQ có
thể bị ảnh hưởng) nằm trong [RESULTS.md](RESULTS.md), được sinh tự động từ `results/`.

## Chainsaw 2.18.3 (tau-engine 1.16.1)

**1. `a or b and c` được hiểu thành `(a or b) and c`.** Đặc tả xếp độ ưu tiên từ thấp đến cao `or`, `and`, `not`
(sigma-rules-specification, mục Condition). Chainsaw chuyển điều kiện Sigma sang biểu thức tau-engine, và bộ phân
tích Pratt của tau-engine gán `BoolSym::Or => 80`, `BoolSym::And => 70` (`src/tokeniser.rs`, hàm
`Token::binding_power`): `or` gắn chặt hơn `and`. Ca: `cond.precedence`. Hai luật SigmaHQ có điều kiện như vậy: `posh_ps_clearing_windows_console_history` (`selection1 or selection2a and selection2b`) và `proc_creation_win_wsl_kali_linux_usage` (`1 of selection_img_* or all of selection_kali_* and not 1 of filter_main_*`); với Chainsaw, `selection1` đứng một mình không còn đủ để kích hoạt luật thứ nhất, và bộ lọc của luật thứ hai áp lên cả nhánh `selection_img_*`.

**2. `not X` là sai khi trường của X vắng mặt.** Trong tau-engine, so sánh trên một trường không có trong sự kiện
cho `SolverResult::Missing`, và `Negate(Missing)` trả `False` (`src/solver.rs`, nhánh `Expression::Negate`). Mẫu
luật phổ biến nhất của SigmaHQ, `selection and not 1 of filter_*`, vì vậy im lặng trên mọi sự kiện thiếu trường mà
bộ lọc nhắc tới. Ca: `type.not-absent`. Trên kho tấn công đây là khác biệt lớn nhất của Chainsaw: sự kiện Security
4688 của Windows cũ không có `ParentProcessName`, nên `proc_creation_win_powershell_non_interactive_execution` (bộ
lọc trên `ParentImage`) mất phần lớn cảnh báo mà pySigma và rsigma cùng báo: ở chế độ khung, Chainsaw chỉ báo 25
trong 326 cảnh báo tham chiếu của luật này.

**3. Giá trị được so theo kiểu, không theo chuỗi.** Số trong luật không khớp chuỗi số trong sự kiện và ngược lại;
boolean `true` trong luật không khớp boolean `true` trong sự kiện (EVTX lưu `Initiated`, `SourceIsIpv6`,
`HasFullTrust`… kiểu Boolean), và chuỗi `'true'` cũng không khớp. Đặc tả nói "All values are treated as
case-insensitive strings". Ca: `type.int-str`, `type.str-int`, `type.bool-bool`, `type.str-bool`; trên mẫu hồi quy,
Chainsaw (chế độ khung) im lặng với ba luật SigmaHQ vì `Initiated`/`HasFullTrust`.

**4. Từ chối nhiều tính năng.** Linter của Chainsaw báo "unsupported modifiers" cho `cased`, `utf16le`/`wide`,
`re|s`, `re|m`, `cidr`, `gt`/`lte`, `exists`, `fieldref`, `neq`; "keyless identifiers cannot be converted" cho mọi
luật keyword; "failed to tokenise" cho định danh bắt đầu bằng `_`; "unsupported condition" cho mẫu `1 of *_b`. Với
`--skip-errors`, các luật này bị bỏ qua; dấu vết duy nhất là dòng đếm số luật không nạp trên stderr.

**5. Tệp ánh xạ.** `mappings/sigma-event-logs-all.yml` liệt kê từng trường; trường không có trong danh sách được
tìm ở gốc tài liệu EVTX (`src/hunt.rs`, `Mapper::find`) nên không bao giờ thấy. Một số trường trỏ sai: `NewValue`
được ánh xạ tới `Event.EventData.NewValue`, trong khi sự kiện Defender 5007 có trường `New Value` (có dấu cách).

## Hayabusa 4.5.2

**6. Không hiểu `1 of them`, `all of them` và mẫu có `*` ở giữa.** Bộ phân tích điều kiện chỉ nhận
`(all|1) of <tiền tố>*` (`src/detections/rule/condition_parser.rs`, biểu thức `OF_SELECTION`); các dạng khác báo
"condition parse error" và luật không được nạp. Ca: `cond.1-of-them`, `cond.all-of-them`, `cond.of-wild-start`.

**7. Phụ thuộc vào bộ chuyển đổi.** Ở chế độ gốc, Hayabusa chạy bản luật do sigma-to-hayabusa-converter sinh ra.
Bộ chuyển đổi bỏ cả luật (dịch vụ không hỗ trợ như `file_access`, `iis-configuration`) hoặc bỏ biến thể Security
4688/5156 khi luật dùng trường không có ở đó ("incompatible field") — nhật ký của bộ chuyển đổi nằm trong
`.cache/converter.log` khi chạy `scripts/build_engines.sh`.

**8. Cắt dấu cách cuối giá trị.** `utils::value_to_string` bỏ khoảng trắng ở cuối mọi giá trị chuỗi
(`src/detections/utils.rs`; chú thích của hàm lấy đúng ví dụ `"NtLmSsp "`). Windows ghi `LogonProcessName` của sự
kiện 4624 là `'NtLmSsp '`, nên nhánh `LogonProcessName: 'NtLmSsp'` (không wildcard) của luật
`win_security_pass_the_hash_2` chỉ khớp sự kiện thật trên Hayabusa: trên kho tấn công, Hayabusa báo 48 cảnh báo của
luật này, tham chiếu chỉ có 5. Theo đặc tả, giá trị không wildcard phải bằng cả giá trị trường, nên các engine còn
lại đúng đặc tả nhưng bỏ lỡ hoạt động mà luật nhắm tới. Ca: `case.trailing-space`.

**9. Luật bị chính Hayabusa tắt.** hayabusa-rules liệt kê trong `config/exclude_rules.txt` các luật SigmaHQ mà
Hayabusa thay bằng luật riêng (ví dụ "Security Eventlog Cleared"); ở chế độ gốc chúng không chạy, kể cả khi bật mọi
luật.

**10. Đầu vào JSON theo quy ước Winlogbeat/NXLog.** Bộ đọc JSON bỏ bản ghi không có `Channel` và lấy tên provider
từ `SourceName` (`src/main.rs`, `analysis_json_file`), nên luật dùng `Provider_Name` không khớp sự kiện JSON phẳng.

## Zircolite 4.11.0 (pySigma-backend-sqlite 2.4.0)

**11. Phán quyết phụ thuộc các sự kiện khác cùng tệp.** Kiểu cột SQLite được lấy từ giá trị đầu tiên gặp của mỗi
trường (`zircolite/flatten_kernel.py`; chú thích trong `core.py`, `reset_logs_table`): nếu giá trị đầu là số, cột là
`INTEGER` và chuỗi `"04688"` về sau bị đổi thành số 4688. Ca: `type.int-leading-zero` (chạy chung: khớp; chạy
riêng: không khớp).

**12. Tên khoá JSON bị đổi.** Khoá không có trong cấu hình ánh xạ thành tên cột sau khi bỏ mọi ký tự không phải
chữ/số (`zircolite/streaming.py`, `_resolve_path`): `Provider_Name` thành `ProviderName`, nên câu SQL của luật tham
chiếu một cột không tồn tại và luật im lặng.

**13. Chữ hoa thường ngoài ASCII; tên trường không phân biệt hoa thường.** `COLLATE NOCASE` của SQLite chỉ gập chữ
ASCII (ca mở `case.non-ascii`); tên cột SQLite không phân biệt hoa thường (ca mở `field.case`).

**14. Bỏ luật trùng SQL.** Zircolite chỉ chạy một luật cho mỗi văn bản SQL (`zircolite/rules.py`) và ghi cảnh báo
cho luật đó. Adapter của nghiên cứu khôi phục cảnh báo cho các luật bị bỏ (xem [METHOD.md](METHOD.md)).

## pySigma 2.5.0 (`sigma.matching`)

**15. Số và boolean không được so như chuỗi.** `EventID: 4688` không khớp `"4688"`, `Enabled: true` không khớp
`"true"`. Ca: `type.int-str`, `type.bool-str`. So sánh `gt` với giá trị chuỗi số làm bộ khớp ném `TypeError`
(ca mở `mod.gt-str`).

## sigma-rust 0.7.0

**16. `null` không khớp trường vắng mặt.** Ca mở `type.null-absent`: pySigma, rsigma, Zircolite và Hayabusa coi
`Field: null` là đúng khi trường không có, sigma-rust và Chainsaw thì không. Trên kho tấn công, điểm để ngỏ này của
đặc tả là nguồn cảnh báo thừa lớn nhất của sigma-rust: các luật có bộ lọc `filter_null: ParentImage: null` (ví dụ
`proc_creation_win_susp_proc_wrong_parent`) không còn loại được sự kiện Security 4688 thiếu `ParentProcessName`;
riêng luật này cho 282 cảnh báo trên sigma-rust so với 9 cảnh báo tham chiếu.

**17. Keyword phải bằng cả giá trị của một trường, và `|all` phải nằm trong cùng một trường.** Keyword `mimikatz`
không khớp `run mimikatz.exe now` (ca mở `kw.substring`); hai keyword `|all` nằm ở hai trường khác nhau không khớp
(`kw.all-fields`). Trên mẫu hồi quy, luật `win_alert_mimikatz_keywords` im lặng.

**18. `1 of them` tính cả định danh bắt đầu bằng `_`.** Đặc tả loại các định danh đó. Ca: `cond.them-underscore`.

**19. Từ chối `re|i`, `re|s`, `re|m`, `neq`** ("Unknown field modifier"); số và boolean so theo kiểu như pySigma.

## rsigma 0.31.0

**20. Đọc EVTX ở dạng lồng.** `engine eval` trên tệp EVTX đưa trường vào `Event.EventData.*`, nên luật SigmaHQ (viết
cho tên phẳng) chỉ khớp được khi không cần trường nào — ở pha A, 1 trên 474 ca (một luật keyword). Ở chế độ khung,
rsigma khớp mọi ca hồi quy: 472 ca đúng số lần, 2 ca khác số lần như ở mọi engine khác.

**21. So số với chuỗi bằng giá trị số.** `"04688"` khớp `4688` (ca `type.int-leading-zero`).
