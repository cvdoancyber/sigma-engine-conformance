# Đề cương nghiên cứu

**Đề tài:** Cùng luật, cùng bằng chứng, khác kết quả — kiểm thử vi sai "N+1 phiên bản" các engine Sigma.

## 1. Bối cảnh và vấn đề

Sigma là định dạng luật phát hiện chung của ngành SOC: một luật viết một lần, chạy trên nhiều SIEM và công cụ
săn tìm. Lời hứa đó dựa trên một giả định ít khi được kiểm tra: mọi engine đọc luật Sigma đều hiểu nó *giống nhau*.
Trên thực tế một luật đi qua ba lớp diễn giải mà đặc tả chỉ quy định một phần:

1. **nguồn log** (`logsource`): luật áp lên kênh nào, Event ID nào — mỗi engine tự ánh xạ;
2. **tên trường**: `Image` của luật ứng với trường nào trong sự kiện EVTX, JSON hay bảng SQL;
3. **ngữ nghĩa so khớp**: chữ hoa thường, wildcard và ký tự thoát, kiểu số và chuỗi, độ ưu tiên toán tử,
   modifier, keyword.

Một khác biệt ở bất kỳ lớp nào cũng làm cảnh báo âm thầm biến mất (hoặc xuất hiện) khi tổ chức đổi công cụ — một
SOC chuyển từ Hayabusa sang Chainsaw, hay từ một SIEM sang pipeline pySigma, mà không biết luật nào đã đổi nghĩa.
Velociraptor mô tả đúng hiện tượng này: phần `logsource` "có thể gây hiểu nhầm", và luật tham chiếu trường mà cảm
biến không thu sẽ hỏng âm thầm ([Velociraptor 2024](https://docs.velociraptor.app/blog/2024/2024-05-09-detection-engineering/)).

## 2. Tổng quan và khoảng trống nghiên cứu

**So sánh engine Sigma hiện có.** Trang "Sigma Engine Comparison" của dự án rsigma lập bảng *tính năng* của 13
engine (correlation, modifier, pipeline) bằng cách đọc mã nguồn, tính đến ngày 2026-12-08, và ghi chú các giới hạn
như Chainsaw bỏ qua luật dùng modifier không hỗ trợ hay sigma-rust từ chối `neq`
([rsigma, sigma-engines.md](https://github.com/timescale/rsigma/blob/2359437d2c6251d92ca72ef2f502f3460f4ea586/docs/content/reference/sigma-engines.md)).
Đó là so sánh *khai báo*, không chạy luật trên dữ liệu. Trang "pySigma Conformance" của cùng dự án chạy một bộ ca
viết từ đặc tả trên *hai* engine (rsigma và bộ khớp của pySigma) và lấy pySigma làm chuẩn
([rsigma, python-conformance.md](https://github.com/timescale/rsigma/blob/2359437d2c6251d92ca72ef2f502f3460f4ea586/docs/content/reference/python-conformance.md)).
Kho SigmaHQ kiểm tra mẫu hồi quy của mình trong CI bằng *một* engine thương mại đóng mã (evtx-sigma-checker của
Nextron) với cấu hình nguồn log THOR (`tests/thor.yml` trong [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)).
Zircolite có công cụ đo *thời gian* chạy của Zircolite, Hayabusa và Chainsaw, đếm số cảnh báo nhưng không so cảnh
báo nào trùng (`tools/tool-benchmark.py` trong [Zircolite](https://github.com/wagga40/Zircolite)).

**Chuyển đổi luật giữa các SIEM.** ARuleCon dùng tác tử LLM chuyển luật giữa SPL, KQL, AQL, YARA-L và ESA, kèm bước
kiểm tra nhất quán bằng cách chạy luật nguồn và luật đích trong môi trường thử
([Xu et al. 2026](https://arxiv.org/abs/2604.06762)) (chưa đọc toàn văn); RulePilot sinh luật từ mô tả bằng một
biểu diễn trung gian và đánh giá bằng độ giống văn bản và chạy thử
([Wang et al. 2025](https://arxiv.org/abs/2511.12224)) (chưa đọc toàn văn). Cả hai kiểm tra *bản dịch* của luật;
ở đây cùng một văn bản luật được đưa cho các engine cùng tuyên bố cài đặt Sigma.

**Hệ sinh thái luật Sigma.** Các nghiên cứu đo chất lượng và sự tiến hoá của kho luật
([Virkud et al. 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/virkud)) (chưa đọc toàn văn),
([Long & Evans 2026](https://arxiv.org/abs/2605.05383)) (chưa đọc toàn văn) và khả năng né luật SIEM
([Uetz et al. 2024](https://arxiv.org/abs/2311.10197)) (chưa đọc toàn văn) đều coi engine chạy luật là cố định.

**Kiểm thử vi sai.** So nhiều cài đặt của cùng một đặc tả để tìm lỗi là kỹ thuật kinh điển: kiểm thử vi sai
(McKeeman 1998, *Digital Technical Journal*) (chưa đọc toàn văn), Csmith với
trình biên dịch C ([Yang et al. 2011](https://doi.org/10.1145/1993498.1993532)) (chưa đọc toàn văn), Frankencerts
với kiểm tra chứng chỉ TLS ([Brubaker et al. 2014](https://doi.org/10.1109/SP.2014.15)) (chưa đọc toàn văn). JEST
mở rộng thành "N+1 phiên bản": N engine JavaScript *và* đặc tả ECMAScript, với ca kiểm thử sinh từ đặc tả nên lỗi
có thể nằm ở engine hoặc ở chính đặc tả ([Park et al. 2021](https://doi.org/10.1109/ICSE43902.2021.00015))
(chưa đọc toàn văn). Nghiên cứu này áp dụng tư tưởng đó cho Sigma, nơi đặc tả viết bằng ngôn ngữ tự nhiên và
nhiều chỗ để ngỏ.

**Khoảng trống.** Chưa có đo đạc thực nghiệm nào chạy *cùng một luật trên cùng một bằng chứng* qua nhiều engine
Sigma, quy mỗi khác biệt về đúng lớp gây ra nó, và đối chiếu từng khác biệt với điều đặc tả thực sự quy định.

## 3. Câu hỏi nghiên cứu

- **RQ1.** Trên 474 ca kiểm thử hồi quy chính thức của SigmaHQ, mỗi engine (ở cấu hình khuyến nghị của nó) tái
  hiện được bao nhiêu ca, và mỗi ca hỏng do lớp nào?
- **RQ2.** Với các ca kiểm thử sinh trực tiếp từ đặc tả, engine nào trả lời sai đặc tả, từ chối tính năng nào, và
  ở những điểm đặc tả để ngỏ thì engine chia rẽ ra sao?
- **RQ3.** Trên dữ liệu tấn công thực (77 nghìn bản ghi EVTX), cảnh báo của các engine trùng nhau đến đâu, và phần
  lệch đến từ nạp luật, nguồn log/ánh xạ trường hay ngữ nghĩa so khớp?

## 4. Phương pháp

1. **Sáu engine, hai chế độ.** Chainsaw, Hayabusa, Zircolite, rsigma, sigma-rust và bộ khớp của pySigma, ghim
   commit hoặc phiên bản. *Chế độ gốc*: engine tự đọc EVTX với cấu hình nguồn log và trường mà tài liệu của nó
   khuyến nghị. *Chế độ khung*: mọi engine nhận cùng sự kiện đã làm phẳng và cùng định tuyến nguồn log (cấu hình
   THOR của SigmaHQ), nên khác biệt còn lại chỉ đến từ nạp luật và so khớp.
2. **Quy nguyên nhân theo tầng.** L0 nạp luật, L1 nguồn log, L2 ánh xạ trường, L3 so khớp; mỗi khác biệt được quy
   về tầng đầu tiên giải thích được nó, bằng chính dữ liệu của engine (linter, tệp ánh xạ, nhật ký bộ chuyển đổi)
   và bằng so sánh chế độ gốc với chế độ khung của cùng engine.
3. **Ba pha.** (A) 474 ca hồi quy của SigmaHQ; (B) 113 ca sinh từ đặc tả, mỗi ca trích dẫn đoạn đặc tả quyết định
   nó hoặc ghi rõ là ca mở; (C) hai kho EVTX tấn công công khai, so cảnh báo theo cặp (luật, bản ghi).
4. **Ca tái hiện tối thiểu** cho mỗi khác biệt (một luật, một sự kiện), kèm cơ chế trong mã nguồn engine.

Chi tiết: [METHOD.md](METHOD.md).

## 5. Dữ liệu

- SigmaHQ/sigma (commit ghim, 2026-12-17): 2.879 luật Windows, 474 ca hồi quy với mẫu EVTX.
- Đặc tả Sigma: sigma-rules-specification và phụ lục modifier v2.1.0 (commit ghim).
- sbousseaden/EVTX-ATTACK-SAMPLES và Yamato-Security/hayabusa-sample-evtx: 877 tệp, 597 tệp sau khi bỏ trùng SHA-256.

## 6. Đánh giá

- Pha A: số ca khớp đúng số lần; mỗi ca lệch có nguyên nhân theo tầng.
- Pha B: đúng / sai / từ chối trên ca có đáp án; phân bố phán quyết trên ca mở; kiểm tra phán quyết khi chạy riêng
  từng ca so với chạy chung.
- Pha C: Jaccard từng cặp chế độ; độ phủ so với tham chiếu (cảnh báo mà hai cài đặt độc lập cùng báo); số luật và
  số cảnh báo lệch theo tầng.
- Tái lập: CI dựng lại cả sáu engine từ commit ghim, chạy lại ba pha và so từng byte kết quả.

## 7. Đóng góp

1. Phép đo thực nghiệm đầu tiên về việc cùng một luật Sigma cho phán quyết khác nhau giữa các engine, trên ca hồi
   quy chính thức và dữ liệu tấn công thực.
2. Bộ ca tuân thủ có trích dẫn đặc tả, tách ca đã quyết định khỏi ca mở — dùng được như bộ kiểm thử cho engine mới.
3. Phân loại nguyên nhân L0–L3 và các ca tái hiện tối thiểu, mỗi ca chỉ đến cơ chế trong mã nguồn engine.
4. Công cụ `sigconf` để người vận hành SOC kiểm tra engine của chính mình trước khi đổi công cụ.

## 8. Hạn chế và đạo đức

Nghiên cứu thuần phòng thủ, chỉ dùng phần mềm, luật và dữ liệu công khai. Giới hạn kỹ thuật: [METHOD.md §7](METHOD.md#7-giới-hạn).

## Tài liệu tham khảo

- Park, J., An, S., Youn, D., Kim, G., Ryu, S. (2021). JEST: N+1-version Differential Testing of Both JavaScript
  Engines and Specification. *ICSE 2021*. https://doi.org/10.1109/ICSE43902.2021.00015 (chưa đọc toàn văn).
- McKeeman, W. M. (1998). Differential Testing for Software. *Digital Technical Journal* (chưa đọc toàn văn).
- Yang, X., Chen, Y., Eide, E., Regehr, J. (2011). Finding and Understanding Bugs in C Compilers. *PLDI 2011*.
  https://doi.org/10.1145/1993498.1993532 (chưa đọc toàn văn).
- Brubaker, C., Jana, S., Ray, B., Khurshid, S., Shmatikov, V. (2014). Using Frankencerts for Automated Adversarial
  Testing of Certificate Validation in SSL/TLS Implementations. *IEEE S&P 2014*. https://doi.org/10.1109/SP.2014.15
  (chưa đọc toàn văn).
- Xu, M., Wang, H., Guo, Y., Yu, Z., Han, W., Lim, H. W., Dong, J. S., Zhang, J. (2026). ARuleCon: Agentic Security
  Rule Conversion. *WWW 2026*. arXiv:2604.06762 (chưa đọc toàn văn).
- Wang, H., Xu, M., Guo, Y., Han, W., Lim, H. W., Dong, J. S. (2025). RulePilot: An LLM-Powered Agent for Security
  Rule Generation. *ICSE 2026*. arXiv:2511.12224 (chưa đọc toàn văn).
- Virkud, A., Wang, G., Bates, A. (2026). Credible Threat Detection? Measuring Contribution Dynamics and Quality
  Control in a Crowdsourced Threat Detection Ecosystem. *USENIX Security 2026* (chưa đọc toàn văn).
- Long, M., Evans, D. (2026). Evolution of Log-Based Detection Rules in Public Repositories. arXiv:2605.05383
  (chưa đọc toàn văn).
- Uetz, R., Herzog, M., Hackländer, L., Schwarz, S., Henze, M. (2024). You Cannot Escape Me: Detecting Evasions of
  SIEM Rules in Enterprise Networks. *USENIX Security 2024*. arXiv:2311.10197 (chưa đọc toàn văn).
- SigmaHQ. Sigma rules specification và Sigma modifiers appendix v2.1.0 (2025-08-02).
  https://github.com/SigmaHQ/sigma-specification
- timescale/rsigma. Sigma Engine Comparison; pySigma Conformance (tài liệu dự án, commit 2359437).
- Velociraptor. Detection Engineering (blog, 2024-05-09).
  https://docs.velociraptor.app/blog/2024/2024-05-09-detection-engineering/
