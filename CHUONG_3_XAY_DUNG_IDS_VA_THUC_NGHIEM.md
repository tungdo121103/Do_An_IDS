# CHƯƠNG 3. XÂY DỰNG HỆ THỐNG IDS VÀ THỰC NGHIỆM

Hệ thống IDS của nhóm gồm hai nhánh phát hiện DDoS và SSH Brute Force. Nhóm chuẩn bị dữ liệu, huấn luyện và đánh giá mô hình trên tập kiểm tra có nhãn của từng nhánh. Sau đó, nhóm đưa các mô hình vào cùng một IDS và chạy thử trong mạng máy ảo để quan sát quá trình thu lưu lượng, phân loại và hiển thị cảnh báo.

## 3.1. Mô hình hệ thống và môi trường triển khai

Mô hình tổng quan của hệ thống IDS gồm ba phần chính.

- **Huấn luyện mô hình học máy**
- **Thu thập lưu lượng và trích xuất đặc trưng**
- **Phát hiện và cảnh báo**

Mỗi mô hình được lưu cùng danh sách đặc trưng đầu vào. Khi vận hành, bộ thu gom các gói tin thành flow và tính các đặc trưng cần thiết. Bộ phát hiện phân nhánh và dùng mô hình đã lưu để phân loại, sau đó chuyển kết quả cho bảng điều khiển.

Hình 3.1 minh họa cách bốn máy ảo kết nối trong mạng nội bộ VMware. Vai trò và địa chỉ IP của từng máy được ghi ở Bảng 3.1.

<p align="center">
  <img src="reports/figures/ch3_vm_environment.png" alt="Bốn máy ảo trong môi trường thử nghiệm IDS, gồm hai máy tạo lưu lượng thử, máy chủ dịch vụ và máy IDS quan sát lưu lượng, nhận nhật ký SSH" width="600">
</p>

*Hình 3.1. Môi trường mạng máy ảo dùng để thử nghiệm IDS.*

**Bảng 3.1. Vai trò và địa chỉ IP của các máy ảo**

| Máy ảo | IPv4 trong mạng mô phỏng | Vai trò |
| --- | --- | --- |
| Kali Linux | `192.168.247.10` | Tạo lưu lượng thử cho dịch vụ web và SSH |
| Bot Ubuntu | `192.168.247.11` | Cung cấp nguồn lưu lượng thứ hai trong lượt thử dịch vụ web |
| Victim Ubuntu Server | `192.168.247.20` | Chạy Apache2 và OpenSSH. Lưu các sự kiện xác thực SSH |
| IDS Ubuntu Desktop | `192.168.247.30` | Thu và tổng hợp gói tin, phân loại flow, nhận sự kiện nhật ký SSH và hiển thị kết quả |

Máy IDS giám sát thụ động lưu lượng trao đổi với Victim. Vì thông tin xác thực SSH được mã hóa trên đường truyền, IDS thu thêm các sự kiện xác thực thất bại từ nhật ký Victim để đối chiếu với dự đoán trên flow.

## 3.2. Chuẩn bị dữ liệu, huấn luyện và đánh giá mô hình

Nhóm dùng hai bộ dữ liệu riêng để xây dựng mô hình phát hiện DDoS và SSH Brute Force. Trong mỗi nhánh, Random Forest và LightGBM học từ cùng một tập huấn luyện. Sau đó, nhóm so sánh kết quả dự đoán của hai mô hình trên cùng một tập kiểm tra có nhãn.

### 3.2.1. Nhánh DDoS

#### 3.2.1.1. Dữ liệu đầu vào và khảo sát nhãn

Nhóm tải 19 tệp CSV từ CIC-DDoS2019 lên Kaggle dưới tên `model_IDS` để lấy mẫu và huấn luyện. Hình 3.2 cho thấy danh sách tệp, phần xem trước của `DrDoS_DNS.csv` và tổng dung lượng 32,37 GB.

<p align="center">
  <img src="reports/figures/ch3_kaggle_ddos_dataset.png" alt="Bộ dữ liệu model_IDS trên Kaggle gồm 19 CSV từ CIC-DDoS2019, đang xem trước tệp DrDoS_DNS.csv" width="620">
</p>

*Hình 3.2. Bộ dữ liệu DDoS được tải lên Kaggle để chuẩn bị và huấn luyện mô hình.*

Tệp `DrDoS_DNS.csv` đang được xem trong Hình 3.2 có 88 cột. Khi tạo bảng mẫu v2, notebook chọn ngay 46 đặc trưng và cột `Label` ở bước đọc CSV, nên bảng mẫu dùng cho huấn luyện có 47 cột.

Trên Kaggle, nhóm đọc lần lượt cột `Label` của từng tệp để thống kê số bản ghi theo nhãn. Kết quả khảo sát ghi nhận 153.960 flow `BENIGN` và 18 nhãn tấn công. Nhóm dùng số bản ghi sẵn có của từng nhãn để xác định số mẫu sẽ lấy ở bước sau.

#### 3.2.1.2. Tiền xử lý và lựa chọn đặc trưng

Nhóm chọn các đặc trưng mà bộ thu IDS có thể tính khi hệ thống vận hành. Bảng 3.2 trình bày cách xử lý từng nhóm cột trong dữ liệu DDoS.

**Bảng 3.2. Cách xử lý các nhóm cột trong dữ liệu DDoS**

| Nhóm cột | Ví dụ về cột hoặc đặc trưng | Cách xử lý |
| --- | --- | --- |
| Cột định danh và thời gian | Mã flow, địa chỉ IP và cổng ở hai đầu, dấu thời gian | Loại khỏi đầu vào để giảm phụ thuộc vào môi trường thu dữ liệu |
| Cột phụ | `Unnamed: 0`, `SimillarHTTP` | Loại cột số thứ tự dư và cột dạng văn bản |
| Nhãn | `Label` | Giữ để lấy mẫu theo nhãn gốc, sau đó dùng để tạo nhãn đầu ra `y` |
| Đặc trưng của flow | `Protocol`, thời lượng, số gói và số byte theo từng chiều, tốc độ trao đổi, khoảng thời gian giữa các gói và cờ TCP | Chọn 46 đặc trưng làm đầu vào `X` |

Sau khi chọn cột, nhóm giữ 46 đặc trưng làm đầu vào cho Random Forest và LightGBM ở nhánh DDoS. Hình 3.3 ghi lại danh sách trên Kaggle theo thứ tự được lưu trong `ddos_feature_manifest_v2.json`. Bộ phát hiện dùng tệp này để đưa dữ liệu vào mô hình theo đúng thứ tự cột lúc huấn luyện.

<div style="width: 100%; max-width: 456px; aspect-ratio: 456 / 454; overflow: hidden; margin: 0 auto;">
  <img src="reports/figures/ch3_kaggle_selected_flow_features.png" alt="Danh sách 46 đặc trưng đầu vào của nhánh DDoS trên Kaggle. Các dòng từ 2 đến 46 cũng dùng cho nhánh SSH." width="456" style="display: block; width: 100%; height: auto; margin: 0;">
</div>

*Hình 3.3. Danh sách 46 đặc trưng đầu vào của nhánh DDoS trên Kaggle.*

`Protocol` cho biết mã giao thức của flow. `Flow Duration` và các cột `IAT` lần lượt mô tả thời lượng flow và các khoảng thời gian giữa các gói, tính bằng micro giây (µs). Khi tính đặc trưng trong mạng máy ảo, bộ thu quy ước `Fwd` là chiều về phía Victim và `Bwd` là chiều từ Victim. Nhánh SSH dùng chung 45 cột từ dòng 2 đến dòng 46 trong hình.

**Chuẩn hóa tên cột khi đọc.** Nhóm dùng `strip()` để bỏ khoảng trắng ở đầu và cuối tên cột. Tên đã chuẩn hóa được dùng để đối chiếu với danh sách cột cần giữ và được áp dụng cho từng khối dữ liệu sau khi đọc.

Notebook đọc CSV theo khối 200.000 dòng. Tham số `usecols` giới hạn các cột được nạp ở 46 đặc trưng và cột `Label`.

```python
wanted_columns = set(DDOS_FEATURES) | {"Label"}
chunks = pd.read_csv(
    path,
    usecols=lambda column: column.strip() in wanted_columns,
    chunksize=200_000,
    low_memory=False,
)
```

**Chuyển kiểu và xử lý giá trị thiếu, vô cực.** Trong mỗi khối, nhóm chuyển các cột đặc trưng về dạng số. Dữ liệu thiếu, giá trị không chuyển được sang số và giá trị vô cực được đưa về `NaN`, sau đó điền 0 vào các ô này. Cách xử lý ở mức từng ô giữ lại flow và nhãn tương ứng để phục vụ bước lấy mẫu.

#### 3.2.1.3. Lấy mẫu, mã hóa nhãn và chia tập dữ liệu

**Giữ mẫu tạm.** Khi đọc từng khối trên Kaggle, notebook giữ tối đa 150.000 flow `BENIGN` và tối đa 10.000 flow cho mỗi nhãn tấn công gốc. Các giới hạn này áp dụng cho số flow giữ tạm trước khi chọn mẫu cho tập cuối.

**Chọn mẫu cho tập cuối.** Nhóm lấy 150.000 flow `BENIGN` và phân bổ tổng cộng 50.000 flow tấn công cho 18 nhãn gốc. Phần lớn các nhãn tấn công đóng góp khoảng 2.980 flow mỗi nhãn. Với nhãn có ít bản ghi, nhóm lấy toàn bộ mẫu sẵn có rồi phân bổ phần còn thiếu cho những nhãn còn đủ dữ liệu.

Sau khi gộp và xáo trộn các mẫu, nhóm thu được bảng `df` gồm 200.000 dòng và 47 cột, với 46 đặc trưng và một cột nhãn.

Nhóm lấy 46 đặc trưng theo đúng thứ tự để tạo đầu vào `X` và áp dụng lại quy tắc làm sạch. Cột `Label` được tách ra để tạo dãy nhãn `y`. Nhóm mã hóa `BENIGN` thành 0 và gộp các nhãn tấn công đã lấy mẫu vào lớp DDoS, mã hóa thành 1.

```python
X = df[DDOS_FEATURES].copy()
X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)
X = X.fillna(0)
y = df["Label"].astype(str).str.upper().str.strip().ne("BENIGN").astype(int)
```

Kết quả trước khi chia tập là `X` có kích thước `(200000, 46)`, `y` có 200.000 nhãn và các cột đầu vào có 0 giá trị thiếu, 0 giá trị vô cực.

Sau khi có bảng đặc trưng `X` và dãy nhãn `y`, nhóm dùng `train_test_split` để dành 20% số flow cho kiểm tra. Tham số `stratify=y` giữ tỷ lệ giữa hai lớp khi chia, còn `random_state=42` giúp tạo lại cùng cách chia khi dùng lại dữ liệu.

```python
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
```

Phép chia giữ tỷ lệ 3:1 giữa lớp bình thường và lớp DDoS trong cả hai tập. Bảng 3.3 ghi số lượng và tỷ lệ từng lớp theo tổng số flow của mỗi tập.

**Bảng 3.3. Phân bố flow DDoS sau khi chia tập**

| Tập dữ liệu | Flow bình thường | Flow DDoS | Tổng số flow |
| --- | ---: | ---: | ---: |
| Huấn luyện | 120.000 (75,0%) | 40.000 (25,0%) | 160.000 |
| Kiểm tra | 30.000 (75,0%) | 10.000 (25,0%) | 40.000 |

#### 3.2.1.4. Huấn luyện và kết quả trên tập kiểm tra

Nhóm huấn luyện Random Forest và LightGBM trên cùng 160.000 flow và cùng bộ 46 đặc trưng. Trong lượt huấn luyện v2 trên Kaggle, nhóm đặt 200 cây cho Random Forest và 200 vòng tăng cường cho LightGBM. Cả hai dùng giá trị khởi tạo ngẫu nhiên 42 và trọng số cân bằng theo tần suất lớp trong tập huấn luyện.

Nhóm đánh giá hai mô hình trên cùng 40.000 flow kiểm tra, gồm 30.000 flow bình thường và 10.000 flow DDoS. Nhãn dự đoán được đối chiếu với nhãn của tập kiểm tra. Bảng 3.4 ghi Accuracy trên toàn tập và Precision, Recall, F1-score của lớp DDoS.

**Bảng 3.4. Kết quả trên tập kiểm tra DDoS**

| Thuật toán | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 99,945% | 99,980% | 99,800% | 99,890% |
| LightGBM | 99,963% | 99,950% | 99,900% | 99,925% |

<p align="center">
  <img src="models/ddos_v2/ddos_random_forest_v2_confusion_matrix.png" alt="Ma trận nhầm lẫn của Random Forest trên tập kiểm tra DDoS" width="420">
</p>

*Hình 3.4. Ma trận nhầm lẫn của Random Forest trên tập kiểm tra DDoS.*

<p align="center">
  <img src="models/ddos_v2/ddos_lightgbm_v2_confusion_matrix.png" alt="Ma trận nhầm lẫn của LightGBM trên tập kiểm tra DDoS" width="420">
</p>

*Hình 3.5. Ma trận nhầm lẫn của LightGBM trên tập kiểm tra DDoS.*

**So sánh trên tập kiểm tra.** Hình 3.4 và Hình 3.5 cho thấy LightGBM bỏ sót 10 flow DDoS, còn Random Forest bỏ sót 20 flow. LightGBM vì vậy có Recall cao hơn. Random Forest có ít cảnh báo nhầm hơn, với 2 flow bình thường bị gắn cờ so với 5 flow của LightGBM. Xét cả Precision và Recall, LightGBM có F1-score cao hơn trên tập kiểm tra này.

Lượt huấn luyện được ghi nhận mất khoảng 17,87 giây với Random Forest và 5,14 giây với LightGBM.

Qua quá trình huấn luyện, nhóm thu được hai mô hình phân loại flow bình thường và DDoS. Sau khi đánh giá trên tập kiểm tra, nhóm xuất mô hình Random Forest thành `ddos_random_forest_v2.joblib` và mô hình LightGBM thành `ddos_lightgbm_v2.joblib`. Bộ phát hiện nạp hai tệp này cùng danh sách 46 đặc trưng theo đúng thứ tự đầu vào để phân loại flow trong nhánh DDoS.

### 3.2.2. Nhánh SSH Brute Force

#### 3.2.2.1. Dữ liệu đầu vào và lọc nhãn

Nhánh SSH sử dụng tệp `Tuesday-WorkingHours.pcap_ISCX.csv` của CICIDS2017. Tệp gốc có 445.909 flow với ba nhãn `BENIGN`, `FTP-Patator` và `SSH-Patator`.

Nhóm chuẩn hóa tên cột và bỏ khoảng trắng thừa trong nhãn, sau đó lọc giữ `BENIGN` và `SSH-Patator`. Sau bước lọc, tập dữ liệu còn 437.971 flow.

Dữ liệu `BENIGN` của ngày này có lưu lượng từ nhiều dịch vụ. Khi vận hành, nhánh SSH chỉ nhận các flow TCP đi đến cổng 22. Sự khác nhau về phạm vi dữ liệu cần được tính đến khi đối chiếu kết quả trên tập kiểm tra với kết quả trong mạng máy ảo.

#### 3.2.2.2. Tiền xử lý và lựa chọn đặc trưng

Nhóm dùng `prepare_ssh_dataset.py` để chuyển các cột dữ liệu về dạng số. Giá trị vô cực và giá trị không chuyển được sang số được đưa về `NaN`.

Nhóm loại 261 dòng có giá trị thiếu ở các cột được kiểm tra và 22.015 dòng trùng trên toàn bộ các cột. Tệp trung gian `ssh_benign_clean.csv` còn 415.695 flow thuộc hai lớp `BENIGN` và `SSH-Patator`.

Nhánh SSH sử dụng 45 đặc trưng từ dòng 2 đến dòng 46 trong Hình 3.3. Khi IDS vận hành, bộ phát hiện nhận diện flow của nhánh này dựa vào giao thức TCP và cổng đích 22. Cột `Protocol` chỉ là đặc trưng đầu vào của nhánh DDoS. Bộ phát hiện lấy 45 cột cho mô hình SSH theo tên và thứ tự ghi trong `ssh_feature_manifest_v1.json`.

Sau khi chọn cột, một số dòng chỉ khác nhau ở những cột đã bỏ trở thành trùng nhau trên cả 45 đặc trưng và cột nhãn. Nhóm dùng `prepare_ssh_train_ready.py` để kiểm tra lại. Các cột được chọn đã ở dạng số hợp lệ và bước này loại thêm 37.434 dòng trùng.

Tệp `ssh_train_ready.csv` sau bước này có 378.261 flow, gồm 375.042 flow `BENIGN` và 3.219 flow `SSH-Patator`. Mỗi dòng có 45 đặc trưng và một cột nhãn.

Nhóm gắn tệp này vào notebook trên Kaggle để lấy mẫu và huấn luyện. Hình 3.6 ghi lại tệp được chọn ở mục **Input**.

<div style="position: relative; overflow: hidden; width: 100%; max-width: 620px; aspect-ratio: 1015 / 625; margin: 0 auto;">
  <img src="reports/figures/ch3_ssh_kaggle_train_ready.png" alt="Tệp ssh_train_ready.csv trên Kaggle, hiển thị tên tệp, số cột và một phần các dòng dữ liệu" width="620" style="position: absolute; display: block; max-width: none; width: 155.7635%; height: auto; left: -54.6798%; top: -26.4%; margin: 0;">
</div>

*Hình 3.6. Tệp dữ liệu SSH sau tiền xử lý được gắn làm đầu vào trên Kaggle.*

Tệp trước lấy mẫu còn 16 flow `BENIGN` có thời lượng âm. Giá trị nhỏ nhất của `Flow Duration` trong Hình 3.6 là −4 µs. Các giá trị âm hữu hạn này vẫn còn sau bước loại giá trị thiếu, vô cực và dòng trùng.

#### 3.2.2.3. Lấy mẫu, mã hóa nhãn và chia tập dữ liệu

Để giảm chênh lệch số mẫu giữa hai lớp, nhóm lấy ngẫu nhiên 15.000 flow `BENIGN` và giữ toàn bộ 3.219 flow `SSH-Patator`. Sau khi lấy mẫu, nhóm tách `Label` ra khỏi 45 cột đầu vào và mã hóa `BENIGN` thành 0, `SSH-Patator` thành 1.

Nhóm chia 18.219 flow theo tỷ lệ 80:20, phân tầng theo nhãn và cố định giá trị khởi tạo ngẫu nhiên ở 42. Bảng 3.5 cho thấy tỷ lệ hai lớp được giữ gần như nhau trong hai tập.

**Bảng 3.5. Phân bố flow SSH sau khi chia tập**

| Tập dữ liệu | Flow bình thường | Flow SSH-Patator | Tổng số flow |
| --- | ---: | ---: | ---: |
| Huấn luyện | 12.000 (82,3%) | 2.575 (17,7%) | 14.575 |
| Kiểm tra | 3.000 (82,3%) | 644 (17,7%) | 3.644 |

#### 3.2.2.4. Huấn luyện và kết quả trên tập kiểm tra

Nhóm dùng cùng 14.575 flow huấn luyện với 45 đặc trưng cho hai thuật toán. Random Forest được đặt 200 cây và tính trọng số theo phân bố nhãn trong tập mẫu dùng để xây dựng từng cây. Với LightGBM, nhóm đặt 200 vòng tăng cường và tính trọng số theo tần suất lớp trên tập huấn luyện. Cả hai dùng giá trị khởi tạo ngẫu nhiên 42.

Nhóm dùng hai mô hình đã huấn luyện để dự đoán trên cùng 3.644 flow kiểm tra. Bảng 3.6 trình bày kết quả đối chiếu với nhãn của các flow này. Precision, Recall và F1-score được tính theo lớp *SSH-Patator*.

**Bảng 3.6. Kết quả trên tập kiểm tra SSH Brute Force**

| Thuật toán | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 99,863% | 100,000% | 99,224% | 99,610% |
| LightGBM | 99,918% | 99,844% | 99,689% | 99,767% |

Hình 3.7 ghi lại đầu ra đánh giá Random Forest trên Kaggle. Giá trị `accuracy` ở phần đầu ảnh tương ứng với 99,863% trên 3.644 flow kiểm tra. Dòng Accuracy bên dưới hiển thị `1.00` do làm tròn đến hai chữ số thập phân.

<p align="center">
  <img src="reports/figures/ch3_ssh_random_forest_kaggle_metrics.png" alt="Đầu ra Kaggle ghi Accuracy 99,863% của Random Forest trên 3.644 flow kiểm tra SSH" width="490">
</p>

*Hình 3.7. Kết quả đánh giá Random Forest của nhánh SSH trên Kaggle.*

<p align="center">
  <img src="models/ssh_v1_artifacts/ssh_random_forest_v1_confusion_matrix.png" alt="Ma trận nhầm lẫn của Random Forest trên tập kiểm tra SSH Brute Force" width="420">
</p>

*Hình 3.8. Ma trận nhầm lẫn của Random Forest trên tập kiểm tra SSH Brute Force.*

<p align="center">
  <img src="models/ssh_v1_artifacts/ssh_lightgbm_v1_confusion_matrix.png" alt="Ma trận nhầm lẫn của LightGBM trên tập kiểm tra SSH Brute Force" width="420">
</p>

*Hình 3.9. Ma trận nhầm lẫn của LightGBM trên tập kiểm tra SSH Brute Force.*

**So sánh trên tập kiểm tra.** Hình 3.8 và Hình 3.9 cho thấy LightGBM bỏ sót 2 trong 644 flow *SSH-Patator*, còn Random Forest bỏ sót 5 flow. LightGBM đạt Recall và F1-score cao hơn. Random Forest phân loại đúng cả 3.000 flow bình thường, còn LightGBM gắn cờ nhầm một flow. Vì vậy, Random Forest đạt Precision cao hơn trên tập kiểm tra này.

Ở nhánh SSH, quá trình huấn luyện cho ra hai mô hình phân loại flow bình thường và SSH Brute Force. Sau bước đánh giá, nhóm lưu Random Forest vào `ssh_random_forest_v1.joblib` và LightGBM vào `ssh_lightgbm_v1.joblib`. Hai tệp mô hình cùng danh sách 45 đặc trưng được dùng để tích hợp nhánh SSH vào IDS.

Hai tập kiểm tra được tách ngẫu nhiên theo flow từ bộ dữ liệu của từng nhánh. Vì vậy, các chỉ số ở mục 3.2 phản ánh kết quả theo cách chia này. Sau khi lưu các mô hình, nhóm tích hợp chúng vào IDS để xử lý những flow do bộ thu của đồ án tạo ra.

## 3.3. Thu thập lưu lượng và tích hợp hệ thống

Sau khi huấn luyện, nhóm đưa các mô hình vào máy IDS để phân loại lưu lượng quan sát được trong mạng máy ảo. Bộ thu tổng hợp gói tin thành flow và ghi ra tệp CSV. Bộ phát hiện đọc tệp này, chọn mô hình phù hợp rồi lưu kết quả để bảng điều khiển hiển thị. Riêng với dịch vụ SSH, nhóm thu thêm dữ liệu xác thực từ máy Victim để đối chiếu với kết quả phân loại. Hình 3.10 minh họa cách hai nguồn dữ liệu đi đến bảng điều khiển.

<p align="center">
  <img src="reports/figures/ids_flow_and_ssh_log_pipeline.png" alt="Đường phân loại flow mạng và đường tiếp nhận nhật ký xác thực từ máy chủ SSH tới bảng điều khiển" width="560">
</p>

*Hình 3.10. Quy trình xử lý lưu lượng và tiếp nhận sự kiện xác thực SSH.*

### 3.3.1. Thu gói và trích xuất đặc trưng

Bộ thu `live_sensor.py` dùng Scapy để quan sát gói tin trên giao diện mạng `ens33` của máy IDS. Trong cấu hình thử nghiệm, bộ thu chỉ giữ các gói IPv4 trao đổi giữa máy Victim và những địa chỉ nguồn đã khai báo. Máy IDS giám sát thụ động trong khi máy Victim tiếp tục tiếp nhận và xử lý các kết nối web và SSH.

Với TCP và UDP, bộ thu gom gói dựa trên địa chỉ IP và cổng ở hai đầu cùng với giao thức truyền tải. Để gộp cả yêu cầu và phản hồi vào cùng một flow, bộ thu quy ước gói hướng đến Victim thuộc chiều đi, còn gói từ Victim thuộc chiều về. Chẳng hạn, khi máy khách kết nối đến cổng 22 của Victim, gói phản hồi từ cổng 22 được ghép với các gói của cùng kết nối đó. Cổng 22 vẫn được ghi là cổng đích trong bản ghi flow.

Khi tạo bản ghi, bộ thu tính thời lượng flow từ chênh lệch thời gian giữa gói đầu và gói cuối, quy đổi sang micro giây và lấy giá trị tối thiểu là 1 µs để tính các đặc trưng tốc độ. Bộ thu cũng tính số gói, tổng số byte theo từng chiều, khoảng thời gian giữa các gói và số lần xuất hiện các cờ TCP. Nhánh DDoS tính kích thước từ độ dài gói tin thu được. Nhánh SSH tính từ độ dài phần dữ liệu TCP. Chẳng hạn, một gói ACK không mang dữ liệu được cộng vào số gói và đóng góp 0 byte vào tổng độ dài.

Bộ thu ghi thêm từng bản ghi đã tổng hợp vào `data/live_flows.csv`. Theo cấu hình mặc định, các flow ngoài TCP cổng đích 22 được xuất theo cửa sổ khoảng hai giây. Với flow SSH, thời điểm xuất bản ghi phụ thuộc vào trạng thái kết nối. Bộ thu ghi flow khi thấy cờ RST, thấy cờ FIN từ cả hai chiều hoặc đã hết thời gian chờ kể từ gói cuối. Do đó, một lần xác thực thất bại có thể đã xuất hiện trong nhật ký Victim khi bộ thu vẫn đang chờ hoàn tất bản ghi flow.

### 3.3.2. Chọn nhánh và phân loại

Bộ phát hiện `realtime_detect.py` ghi nhớ vị trí đọc trong tệp CSV để mỗi lượt xử lý tối đa 250 bản ghi mới. Trong từng lô, bộ phát hiện kiểm tra giao thức và cổng đích. Các flow TCP có cổng đích 22 được đưa vào nhánh SSH Brute Force. Các flow còn lại trong phạm vi thu thập được đưa vào nhánh DDoS.

Sau khi phân nhánh, bộ phát hiện tạo đầu vào từ 46 đặc trưng của mô hình DDoS hoặc 45 đặc trưng của mô hình SSH. Tên và thứ tự cột được lấy từ tệp mô tả đi kèm từng nhánh để khớp với đầu vào đã dùng khi huấn luyện. Cổng đích phục vụ phân nhánh, còn địa chỉ IP được dùng khi ghi nhật ký xử lý. Trước khi dự đoán, bộ phát hiện kiểm tra các đặc trưng cần thiết và chuyển giá trị về dạng số. Nếu thiếu cột hoặc gặp giá trị thiếu hay vô cực, bước kiểm tra báo lỗi trước khi đưa dữ liệu vào mô hình.

Trên bảng điều khiển, người dùng có thể chọn Random Forest hoặc LightGBM cho từng nhánh. Với cùng một lô đầu vào, mỗi nhóm flow được xử lý bằng mô hình đang chọn của nhánh tương ứng. Sau khi dự đoán, hệ thống lưu bản tổng hợp theo lô vào SQLite, gồm thời điểm xử lý, tên mô hình, số flow thuộc mỗi lớp và tỷ lệ flow được dự đoán là tấn công. Các lô có flow bị gắn cờ được đưa vào lịch sử cảnh báo của nhánh.

### 3.3.3. Hiển thị cảnh báo và đối chiếu nhật ký SSH

Bảng điều khiển được xây dựng bằng Flask và có hai trang giám sát. Cả hai trang hiển thị số flow đã xử lý và cảnh báo từ mô hình. Trang DDoS còn hiển thị tỷ lệ flow được gắn cờ trong lô gần nhất. Trang SSH có thêm số liệu từ nhật ký xác thực trên Victim.

Trình duyệt yêu cầu cập nhật số liệu khoảng hai giây một lần. Khi IDS đang chạy, mỗi yêu cầu cũng kích hoạt một lượt xử lý các bản ghi mới. Kết quả xuất hiện sau khi bộ thu ghi flow, bộ phát hiện xử lý lô và giao diện nhận số liệu. Vì thế, hệ thống giám sát gần thời gian thực.

Để theo dõi các lần xác thực thất bại, nhóm chạy chương trình `ssh_auth_agent.py` trên Victim. Chương trình đọc các mục mới trong nhật ký dịch vụ SSH và chọn những dòng báo sai mật khẩu. Với mỗi sự kiện, chương trình gửi về IDS mã sự kiện, địa chỉ IP và cổng nguồn.

Nhóm cấu hình cùng một giá trị `IDS_SSH_AUTH_TOKEN` cho chương trình trên Victim và ứng dụng Flask trên IDS. Victim gửi token kèm mỗi yêu cầu chuyển sự kiện. Ứng dụng Flask đối chiếu token nhận được với giá trị đã cấu hình trước khi ghi nhận sự kiện.

IDS dùng mã sự kiện để tránh ghi trùng và thống kê các lần thất bại theo từng khoảng 10 giây để vẽ biểu đồ. Cảnh báo từ nhật ký được ghi khi IDS nhận đủ 10 sự kiện từ cùng một địa chỉ IP trong khoảng 60 giây.

Trang SSH đếm số lần xác thực thất bại theo nhật ký và số flow bị gắn cờ theo dự đoán của mô hình. Một kết nối SSH có thể chứa nhiều lần thử xác thực nên hai bộ đếm có thể tăng theo nhịp khác nhau. Nếu nhật ký đạt ngưỡng cảnh báo trong khi mô hình xếp các flow đã xử lý vào lớp bình thường, giao diện vẫn hiển thị cảnh báo từ nhật ký.

## 3.4. Thực nghiệm và kết quả trong mạng máy ảo

Nhóm thử IDS với hai dịch vụ trên Victim là web và SSH. Trong mỗi kịch bản, Random Forest và LightGBM được chạy ở hai lượt riêng. Nhóm ghi lại số flow đã xử lý và các cảnh báo xuất hiện. Vì từng flow trong mạng máy ảo chưa có nhãn đối chứng, các tỷ lệ ở mục này mô tả số flow được gắn cờ trong từng lượt.

**Chuẩn bị môi trường thực nghiệm**

Nhóm dùng chung cấu hình mạng ở Bảng 3.1 cho cả hai kịch bản. Hình 3.11 đến Hình 3.13 minh họa bước kiểm tra các địa chỉ thuộc dải `192.168.247.0/24`, trạng thái dịch vụ trên Victim và quá trình khởi động IDS.

**Victim Ubuntu Server** chạy Apache2 trên cổng 80 và OpenSSH trên cổng 22. Trong Hình 3.11, giao diện `ens33` có địa chỉ `192.168.247.20` và cả hai dịch vụ đều ở trạng thái đang chạy.

<p align="center">
  <img src="reports/figures/ch3_vm_victim_ip_and_services.png" alt="Victim Ubuntu Server có địa chỉ 192.168.247.20 trên ens33. Dịch vụ Apache2 và SSH đều đang chạy." width="620">
</p>

*Hình 3.11. Địa chỉ IPv4 và trạng thái dịch vụ trên máy Victim.*

**Kali Linux** tham gia cả hai kịch bản. **Bot Ubuntu** là nguồn lưu lượng thứ hai trong lượt thử web. Hình 3.12 ghi lại địa chỉ `192.168.247.10` trên `eth0` của Kali và `192.168.247.11` trên `ens33` của Bot Ubuntu.

<p align="center">
  <img src="reports/figures/ch3_vm_kali_ip.png" alt="Kali Linux có địa chỉ 192.168.247.10 trên eth0." width="620">
  <br>
  <img src="reports/figures/ch3_vm_bot_ip.png" alt="Bot Ubuntu có địa chỉ 192.168.247.11 trên ens33." width="620">
</p>

*Hình 3.12. Địa chỉ IPv4 của Kali Linux và Bot Ubuntu trong mạng thực nghiệm.*

**IDS Ubuntu Desktop** dùng địa chỉ `192.168.247.30` trên giao diện `ens33`. Khi chuẩn bị thực nghiệm, nhóm mở hai cửa sổ terminal như Hình 3.13. Cửa sổ bên trái chạy bộ thu Scapy để quan sát lưu lượng trên `ens33`. Cửa sổ bên phải khởi động ứng dụng Flask để nạp mô hình và phục vụ bảng điều khiển. Hai thành phần này được dùng chung cho các lượt thử DDoS và SSH.

<p align="center">
  <img src="reports/figures/ch3_vm_ids_ip.png" alt="IDS Ubuntu Desktop có địa chỉ 192.168.247.30 trên ens33." width="620">
  <br>
  <img src="reports/figures/ch3_vm_ids_startup.png" alt="Hai terminal trên IDS Ubuntu Desktop. Bên trái là bộ thu đang lắng nghe trên ens33, bên phải là quá trình khởi động Flask." width="820">
</p>

*Hình 3.13. Địa chỉ IPv4 và quá trình khởi động bộ thu, bảng điều khiển trên máy IDS.*

Ảnh hai terminal minh họa thời điểm khởi động. Bộ thu đã lắng nghe và bộ đếm gói thuộc phạm vi thử nghiệm đang ở 0. Terminal Flask ghi nhận cảnh báo chênh lệch phiên bản scikit-learn khi nạp mô hình.

### 3.4.1. Thử nghiệm phát hiện DDoS dạng HTTP Flood

**Kịch bản demo.** Kali Linux khởi đầu lượt thử HTTP Flood và cùng Bot Ubuntu gửi lưu lượng đến dịch vụ web trên Victim trong mạng nội bộ VMware. Nhóm quan sát IDS có thu được flow từ hai nguồn và hiển thị cảnh báo DDoS hay không.

**Kết quả thực nghiệm.** Nhóm thực hiện một lượt với Random Forest và một lượt với LightGBM. Bảng 3.7 tổng hợp số flow đã phân loại và tỷ lệ flow được gắn cờ của từng mô hình. Hình 3.14 và Hình 3.15 ghi lại kết quả hiển thị trên bảng điều khiển trong hai lượt thử.

**Bảng 3.7. Kết quả quan sát trong kịch bản HTTP Flood**

| Chỉ số | Random Forest | LightGBM |
| --- | ---: | ---: |
| Tổng flow đã phân loại | 45.927 | 45.000 |
| Flow được dự đoán là DDoS | 867 | 5.665 |
| Flow được dự đoán là bình thường | 45.060 | 39.335 |
| Tỷ lệ flow được mô hình gắn cờ | 1,89% | 12,59% |

Tỷ lệ trong Bảng 3.7 được tính trên toàn bộ flow đã xử lý của từng lượt. Chỉ số `Last Attack Rate` trên hai ảnh tính riêng cho lô xử lý gần nhất.

<p align="center">
  <img src="reports/demo_2026-10-27/ddos_random_forest.png" alt="Bảng điều khiển DDoS với Random Forest ghi nhận 867 flow được dự đoán là DDoS" width="620">
</p>

*Hình 3.14. Kết quả lượt thử HTTP Flood với Random Forest.*

<p align="center">
  <img src="reports/demo_2026-10-27/ddos_lightgbm.png" alt="Bảng điều khiển DDoS với LightGBM ghi nhận 5.665 flow được dự đoán là DDoS" width="620">
</p>

*Hình 3.15. Kết quả lượt thử HTTP Flood với LightGBM.*

**Đánh giá và so sánh.** Bảng điều khiển ghi nhận cảnh báo từ mô hình ở cả hai lượt. Lượt dùng LightGBM có tỷ lệ gắn cờ 12,59%, cao hơn mức 1,89% của lượt dùng Random Forest. Mỗi tỷ lệ được tính trên số flow đã phân loại trong lượt tương ứng.

### 3.4.2. Thử nghiệm phát hiện SSH Brute Force

**Kịch bản demo.** Trước lượt thử, nhóm khởi động chương trình chuyển nhật ký trên Victim với token đã cấu hình như ở mục 3.3.3. Kali Linux đóng vai trò máy khách trong lượt thử dò mật khẩu SSH trên Victim. IDS tiếp nhận các sự kiện xác thực thất bại từ nhật ký máy chủ và xử lý flow SSH do bộ thu tạo ra. Nhóm quan sát cảnh báo từ nhật ký và cảnh báo từ mô hình trên cùng trang giám sát.

**Kết quả thực nghiệm.** Nhóm thực hiện một lượt với Random Forest và một lượt với LightGBM. Bảng 3.8 tổng hợp số lần xác thực thất bại, số flow SSH được phân loại và số flow mà từng mô hình gắn cờ. Hình 3.16 và Hình 3.17 ghi lại kết quả trên bảng điều khiển của hai lượt thử.

**Bảng 3.8. Kết quả quan sát trong kịch bản dò mật khẩu SSH**

| Chỉ số | Random Forest | LightGBM |
| --- | ---: | ---: |
| Xác thực thất bại ghi trong nhật ký Victim | 59 | 58 |
| Flow SSH được IDS phân loại | 12 | 11 |
| Flow SSH được mô hình gắn cờ | 1 | 0 |
| Tỷ lệ flow được mô hình gắn cờ | 8,3% | 0% |

<p align="center">
  <img src="reports/demo_2026-11-04/ssh_random_forest_final.png" alt="Bảng điều khiển SSH với Random Forest hiển thị 59 lần xác thực thất bại và 1 trong 12 flow bị gắn cờ" width="620">
</p>

*Hình 3.16. Kết quả lượt thử SSH với Random Forest.*

<p align="center">
  <img src="reports/demo_2026-11-04/ssh_lightgbm_final.png" alt="Bảng điều khiển SSH với LightGBM hiển thị 58 lần xác thực thất bại và 0 trong 11 flow bị gắn cờ" width="620">
</p>

*Hình 3.17. Kết quả lượt thử SSH với LightGBM.*

**Đánh giá và so sánh.** Nhật ký xác thực tạo cảnh báo ở cả hai lượt. Random Forest gắn cờ 1 trong 12 flow, còn LightGBM xếp cả 11 flow ở lượt còn lại vào lớp bình thường. Trong hai ảnh, Hình 3.16 ghi nhận cả cảnh báo từ mô hình và cảnh báo từ nhật ký.

### 3.4.3. Đối chiếu kết quả trên tập kiểm tra và trong mạng máy ảo

Ở nhánh DDoS, LightGBM bỏ sót ít flow tấn công hơn trên tập kiểm tra, còn Random Forest cảnh báo nhầm ít hơn. Trong mạng máy ảo, cả hai mô hình đều tạo cảnh báo trong lượt thử HTTP Flood và lượt dùng LightGBM có tỷ lệ flow được gắn cờ cao hơn. Tỷ lệ gắn cờ tính trên toàn bộ flow đã xử lý ở mỗi lượt. Recall trên tập kiểm tra tính phần flow tấn công được nhận diện đúng trong số các flow thực sự mang nhãn tấn công.

Ở nhánh SSH, LightGBM cũng có Recall cao hơn trên tập kiểm tra. Khi chạy trên máy ảo, cảnh báo từ mô hình chỉ xuất hiện ở lượt dùng Random Forest. Dữ liệu bình thường dùng để tạo tập huấn luyện và tập kiểm tra gồm flow từ nhiều dịch vụ, còn nhánh SSH khi vận hành nhận các flow TCP hướng đến cổng 22. Khác biệt về dữ liệu đầu vào là một yếu tố cần xem xét khi giải thích kết quả.

Để đo Accuracy, Precision và Recall trong mạng máy ảo, cần cho cả hai mô hình dự đoán trên cùng một tập flow thu từ môi trường này và đối chiếu với nhãn của từng flow.

## 3.5. Kết chương

Chương 3 đã trình bày quá trình xây dựng hai nhánh phát hiện DDoS và SSH Brute Force. Nhóm chuẩn bị dữ liệu từ CIC-DDoS2019 và CICIDS2017, lựa chọn đặc trưng rồi huấn luyện Random Forest và LightGBM trên cùng tập huấn luyện của từng nhánh. Kết quả trên các tập kiểm tra có nhãn cho thấy LightGBM bỏ sót ít flow tấn công hơn, còn Random Forest cảnh báo nhầm ít flow bình thường hơn. Sau khi đánh giá, nhóm lưu bốn mô hình cùng danh sách đặc trưng tương ứng để tích hợp vào IDS.

Khi triển khai trên VMware, nhóm dùng chung bộ thu lưu lượng và bảng điều khiển cho hai nhánh. Bộ thu tổng hợp gói tin thành flow và tính các đặc trưng đầu vào. Bộ phát hiện đưa mỗi flow vào nhánh tương ứng, dùng mô hình đã lưu để phân loại rồi chuyển kết quả lên bảng điều khiển. Riêng ở nhánh SSH, nhóm tiếp nhận thêm các sự kiện xác thực thất bại từ nhật ký Victim để theo dõi hành vi đăng nhập trên máy chủ.

Trong kịch bản HTTP Flood, cả hai mô hình đều tạo cảnh báo ở lượt thử tương ứng. Với SSH, nhật ký Victim tạo cảnh báo trong cả hai lượt, còn cảnh báo từ mô hình xuất hiện ở lượt Random Forest. Kết quả này cho thấy nhật ký máy chủ giúp người theo dõi nhận biết các lần xác thực thất bại ngay cả khi mô hình xếp các flow đã xử lý vào lớp bình thường.

Các lượt thử đã kiểm chứng được quá trình thu lưu lượng, phân loại flow và hiển thị cảnh báo trong hai kịch bản trên mạng máy ảo. Các chỉ số Accuracy, Precision và Recall của chương được tính trên tập kiểm tra có nhãn của từng nhánh. Để đánh giá khả năng phân loại khi IDS vận hành, cần thu và gán nhãn flow trong mạng máy ảo, sau đó dùng cùng tập dữ liệu này để đối chiếu dự đoán của hai mô hình.
