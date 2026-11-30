# CHƯƠNG 2. PHÁT HIỆN TẤN CÔNG DDOS VÀ SSH BRUTE FORCE DỰA TRÊN HỌC MÁY

Trong lưu lượng mạng, dấu hiệu đáng chú ý có thể nằm ở cách nhiều gói tin được trao đổi trong một khoảng thời gian. Để dùng các dấu hiệu đó cho bài toán phát hiện tấn công, hệ thống cần biểu diễn chúng thành dữ liệu mà mô hình có thể phân tích. Chương này giới thiệu các dạng học máy và nguyên lý của những thuật toán dựa trên cây. Trên cơ sở đó, nhóm xác định đầu vào, đầu ra và cách đánh giá mô hình cho hai bài toán phát hiện DDoS và SSH Brute Force.

## 2.1. Học máy

### 2.1.1. Giới thiệu

Học máy (machine learning) là một lĩnh vực của trí tuệ nhân tạo, nghiên cứu cách sử dụng dữ liệu hoặc kinh nghiệm để cải thiện khả năng thực hiện một nhiệm vụ của chương trình máy tính. Trong bài toán dự đoán, thuật toán tìm ra các quy luật từ những mẫu đã quan sát. Kết quả của quá trình học là một mô hình có thể đưa ra dự đoán cho các mẫu mới.

Học máy phù hợp với những bài toán khó quy định trước toàn bộ cách xử lý. Chẳng hạn, để nhận dạng chữ viết tay, mô hình có thể học từ nhiều hình ảnh của cùng một ký tự được viết theo các nét khác nhau. Sau khi huấn luyện, có thể dùng những hình ảnh dành riêng cho kiểm tra để xem mô hình nhận dạng ra sao khi gặp cách viết mới.

### 2.1.2. Ứng dụng của học máy

Trong khai phá dữ liệu (data mining), học máy hỗ trợ tìm các quy luật và mối liên hệ trong những tập dữ liệu lớn. Ví dụ, có thể phân tích các hóa đơn mua hàng để biết những mặt hàng nào thường xuất hiện cùng nhau. Kết quả giúp người phân tích nhận ra các xu hướng khó thấy khi xem từng giao dịch riêng lẻ.

Trong nhận dạng mẫu (pattern recognition), mô hình có thể gán nhãn cho dữ liệu đầu vào, chẳng hạn phân loại thư rác dựa trên các đặc điểm của thư điện tử. Bài toán phát hiện tấn công mạng cũng có thể đặt theo hướng phân loại. Đầu vào khi đó là những đặc trưng đo được từ lưu lượng, còn nhãn cho biết mẫu thuộc lớp bình thường hay lớp tấn công đang xét.

### 2.1.3. Các dạng học máy

Ba dạng học máy được trình bày dưới đây khác nhau về thông tin mà thuật toán sử dụng trong quá trình học.

**a) Học có giám sát (supervised learning)**

Mỗi mẫu huấn luyện gồm dữ liệu đầu vào và kết quả đã biết. Thuật toán dựa vào các cặp dữ liệu này để học cách dự đoán kết quả cho mẫu mới. Nếu đầu ra là một nhãn trong số các lớp đã xác định, bài toán được gọi là phân loại (classification). Chẳng hạn, mô hình có thể dự đoán một sản phẩm đạt hay không đạt yêu cầu dựa trên các phép đo của sản phẩm đó. Nếu đầu ra là giá trị số trên một thang đo liên tục, bài toán được gọi là hồi quy (regression), ví dụ dự đoán lượng điện tiêu thụ trong ngày tiếp theo.

**b) Học không giám sát (unsupervised learning)**

Thuật toán tìm cấu trúc trong dữ liệu khi các mẫu chưa có nhãn đích. Một bài toán thường gặp là phân cụm (clustering), trong đó các mẫu tương tự được xếp vào cùng một nhóm. Chẳng hạn, có thể nhóm các bản ghi lưu lượng theo thời lượng kết nối và lượng dữ liệu trao đổi để khảo sát những nhóm có đặc điểm khác nhau.

Khai phá luật kết hợp (association rule mining) cũng giúp tìm quan hệ giữa các thuộc tính trong dữ liệu không có nhãn đích. Với luật $B \Rightarrow A$, độ tin cậy của luật là tỷ lệ mẫu có $A$ trong số các mẫu đã có $B$, tương ứng với xác suất có điều kiện $P(A\mid B)$. Chẳng hạn, nếu 80% số hóa đơn có bánh mì cũng có bơ thì luật “mua bánh mì thì mua bơ” có độ tin cậy 80%.

**c) Học tăng cường (reinforcement learning)**

Trong học tăng cường, tác tử lựa chọn hành động, tương tác với môi trường và nhận phần thưởng từ những tương tác đó. Mục tiêu là học cách chọn hành động để tối đa hóa tổng phần thưởng kỳ vọng theo thời gian. Phần thưởng có thể xuất hiện ngay sau một hành động hoặc chỉ có sau một chuỗi hành động. Ví dụ, trong bài toán đánh cờ, tác tử có thể chỉ nhận phần thưởng khi ván cờ kết thúc. Qua nhiều ván, tác tử dần học được cách chọn nước đi dựa trên ảnh hưởng của chúng đến kết quả chung cuộc.

Trong đồ án, các mẫu dùng để huấn luyện đã có nhãn bình thường hoặc tấn công. Vì vậy, nhóm đặt bài toán phát hiện DDoS và SSH Brute Force theo hướng phân loại có giám sát.

### 2.1.4. Một số thuật toán học máy

**a) Cây quyết định (Decision Tree)**

**Khái niệm**

Cây quyết định là mô hình có cấu trúc dạng cây, dùng cho bài toán phân loại và hồi quy. Khi xây dựng cây phân loại, quá trình chia bắt đầu từ các mẫu huấn luyện tại nút gốc. Mỗi nút có nhánh con biểu diễn một phép kiểm tra trên đặc trưng. Các nhánh tương ứng với kết quả của phép kiểm tra, còn nút lá cho biết lớp dự đoán. Khi phân loại một mẫu mới, mô hình lần theo các điều kiện từ nút gốc đến nút lá.

<p align="center">
  <img src="reports/figures/decision_tree_structure_nguyen_vinh_quang.png" alt="Cây quyết định gồm nút gốc, nút trong và các nút lá" width="560">
</p>

*Hình 2.1. Cấu trúc của cây quyết định.*

**Nguyên lý hoạt động**

Cây được xây dựng từ nút gốc xuống các nút lá. Với đặc trưng dạng số, mỗi phép chia có thể được viết thành điều kiện $x_j \leq t$, trong đó $x_j$ là giá trị của đặc trưng thứ $j$ và $t$ là ngưỡng chia. Các mẫu thỏa điều kiện đi sang trái, những mẫu còn lại đi sang phải. Thuật toán chọn phép chia dựa trên mức cải thiện tại nút hiện tại. Đây là cách xây dựng tham lam, vì mỗi quyết định dựa trên lợi ích của bước đang xét.

Hai tiêu chí thường gặp là chỉ số Gini và mức giảm entropy. Chỉ số Gini đo mức độ pha trộn giữa các lớp tại một nút. Gọi $p_k$ là tỷ lệ mẫu thuộc lớp $k$ tại nút đang xét, ta có

$$
G = 1 - \sum_k p_k^2
$$

Nút chỉ chứa một lớp có $G=0$. Khi các mẫu có trọng số bằng nhau, giá trị Gini sau khi chia tập $S$ thành hai tập con $S_L$ và $S_R$ được tính theo tỷ lệ số mẫu của mỗi nút con.

$$
G_{\mathrm{sau}} =
\frac{|S_L|}{|S|}G(S_L) + \frac{|S_R|}{|S|}G(S_R)
$$

Trong các phép chia đang xét tại cùng một nút, $G_{\mathrm{sau}}$ càng nhỏ thì mức giảm Gini càng lớn. Quá trình chia tiếp tục ở các nút con đến khi đạt giới hạn độ sâu hoặc thỏa điều kiện dừng khác, chẳng hạn số mẫu còn lại quá ít để tiếp tục chia.

Entropy cũng mô tả mức độ pha trộn của các lớp. Entropy bằng 0 nếu các mẫu tại nút đều thuộc một lớp. Với cùng số lớp có thể có, entropy đạt giá trị lớn nhất khi các lớp có tỷ lệ bằng nhau. Độ lợi thông tin (Information Gain) là mức giảm entropy sau khi chia. Với một phép chia nhị phân từ $S$ thành $S_L$ và $S_R$, hai đại lượng được tính như sau.

$$
H(S) = -\sum_{k:\,p_k>0} p_k\log_2 p_k
$$

$$
\mathrm{IG} = H(S) -
\left[\frac{|S_L|}{|S|}H(S_L) + \frac{|S_R|}{|S|}H(S_R)\right]
$$

Với hai phép chia tại cùng một nút, phép chia có độ lợi thông tin lớn hơn sẽ làm entropy giảm nhiều hơn.

**Ưu điểm và hạn chế**

Có thể giải thích dự đoán bằng cách lần theo các điều kiện trên đường đi của mẫu. Cây cũng có thể biểu diễn quan hệ giữa nhiều đặc trưng, vì phép kiểm tra ở nút sau phụ thuộc vào kết quả tại nút trước. Khi cây phát triển quá sâu, các nút lá có thể chỉ chứa rất ít mẫu, khiến mô hình nhạy với nhiễu trong tập huấn luyện. Giới hạn độ sâu hoặc số mẫu tối thiểu tại lá giúp kiểm soát độ phức tạp.

**Ví dụ minh họa**

Bảng 2.1 gồm tám flow giả định với hai đặc trưng là thời lượng và số gói. Các nhãn *Bình thường* và *Nghi vấn* được đặt để minh họa cách xây dựng cây.

**Bảng 2.1. Dữ liệu giả định dùng trong ví dụ cây quyết định**

| Flow | Thời lượng (giây) | Số gói | Nhãn |
| --- | ---: | ---: | --- |
| A | 1 | 6 | Bình thường |
| B | 2 | 16 | Bình thường |
| C | 3 | 24 | Bình thường |
| D | 4 | 31 | Nghi vấn |
| E | 5 | 9 | Nghi vấn |
| F | 6 | 14 | Nghi vấn |
| G | 7 | 20 | Nghi vấn |
| H | 8 | 28 | Bình thường |

**Bước 1. So sánh theo Gini.** Tại nút gốc, mỗi lớp chiếm $4/8$ số flow nên $G=1-(4/8)^2-(4/8)^2=0{,}5$. Xét hai ngưỡng minh họa.

- **Chia theo số gói không quá 17.** Dựa vào Bảng 2.1, các flow A, B, E và F đi sang trái. Các flow C, D, G và H đi sang phải. Mỗi nút con có hai flow bình thường và hai flow nghi vấn, nên Gini sau khi chia vẫn bằng $0{,}5$.
- **Chia theo thời lượng không quá 3,5 giây.** Các flow A, B và C đi sang trái. Cả ba đều bình thường nên Gini của nút trái bằng $0$. Trong năm flow ở nút phải, H là flow bình thường và bốn flow còn lại là nghi vấn. Gini của nút phải bằng $1-(1/5)^2-(4/5)^2=0{,}32$. Do hai nút chứa lần lượt ba và năm flow, Gini sau khi chia là $(3/8)\times 0+(5/8)\times 0{,}32=0{,}20$.

**Bước 2. Đối chiếu theo độ lợi thông tin.** Nút gốc có tỷ lệ hai lớp là 1:1 nên entropy bằng 1 bit. Với ngưỡng 17 gói, tỷ lệ đó giữ nguyên ở cả hai nút con nên độ lợi thông tin bằng 0. Với ngưỡng 3,5 giây, nút trái chỉ có một lớp nên entropy bằng 0. Nút phải có tỷ lệ hai lớp là $1/5$ và $4/5$, từ đó tính được entropy như sau.

$$
H(S_R) = -\frac{1}{5}\log_2\!\left(\frac{1}{5}\right)
         -\frac{4}{5}\log_2\!\left(\frac{4}{5}\right)
         \approx 0{,}722 \text{ bit}
$$

Entropy sau khi chia xấp xỉ $(3/8)\times 0+(5/8)\times 0{,}722=0{,}451$ bit. Lấy entropy trước phép chia trừ đi giá trị này, ta được độ lợi thông tin khoảng $1-0{,}451=0{,}549$ bit.

**Bước 3. Xây dựng cây.** Cả hai tiêu chí đều ưu tiên ngưỡng thời lượng 3,5 giây trong hai phương án đã xét. Sau phép chia ở nút gốc, nút bên phải còn năm flow. Chia tiếp tại ngưỡng thời lượng 7,5 giây đưa bốn flow nghi vấn sang trái và flow H sang phải. Hình 2.2 thể hiện cây sau hai phép chia.

<p align="center">
  <img src="reports/figures/decision_tree_flow_example.png" alt="Cây phân loại tám flow giả định bằng hai phép chia thời lượng ở 3,5 và 7,5 giây" width="560">
</p>

*Hình 2.2. Cây quyết định thu được từ dữ liệu minh họa trong Bảng 2.1.*

**Dự đoán cho flow mới.** Xét flow X có thời lượng 5,5 giây và 17 gói. Trên Hình 2.2, X đi sang phải ở nút gốc vì thời lượng vượt 3,5 giây. Ở nút tiếp theo, X đi sang trái vì thời lượng không quá 7,5 giây. Nút lá cho kết quả *Nghi vấn*.

**b) Rừng ngẫu nhiên (Random Forest)**

**Khái niệm**

Random Forest kết hợp nhiều cây quyết định để giải bài toán phân loại hoặc hồi quy. Trong quá trình xây dựng cây, dữ liệu và các đặc trưng dùng để xét phép chia được chọn ngẫu nhiên. Khi dự đoán, cùng một mẫu được đưa qua từng cây rồi các kết quả được tổng hợp thành đầu ra chung như minh họa ở Hình 2.3.

<p align="center">
  <img src="reports/figures/random_forest_structure_nguyen_duc_linh.png" alt="Một mẫu đi qua nhiều cây và các kết quả được tổng hợp thành dự đoán chung" width="560">
</p>

*Hình 2.3. Sơ đồ dự đoán của Random Forest.*

**Nguyên lý hoạt động**

Có thể mô tả cách xây dựng và sử dụng Random Forest qua ba bước.

1. **Tạo dữ liệu cho từng cây.** Từ tập huấn luyện, thuật toán lấy mẫu có hoàn lại để tạo một tập riêng cho mỗi cây. Một bản ghi có thể được chọn nhiều lần trong tập của một cây và vắng mặt trong tập của cây khác.
2. **Xây dựng cây.** Tại mỗi nút, thuật toán chọn ngẫu nhiên một nhóm đặc trưng để xét phép chia. Sự ngẫu nhiên ở cả bước lấy mẫu và bước chọn đặc trưng giúp các cây hình thành những quy tắc phân loại khác nhau.
3. **Tổng hợp dự đoán.** Mỗi cây dự đoán cho cùng một mẫu. Các kết quả được gộp thành đầu ra chung, chẳng hạn bằng biểu quyết theo nhãn hoặc bằng cách lấy trung bình xác suất của từng lớp.

Phép lấy mẫu có hoàn lại ở bước 1 cũng tạo ra các mẫu OOB (out-of-bag). Đây là những bản ghi của tập huấn luyện vắng mặt trong dữ liệu dùng để xây dựng một cây cụ thể. Để đánh giá bằng OOB, hệ thống dự đoán cho từng bản ghi bằng những cây mà lần lấy mẫu của chúng bỏ qua bản ghi đó, rồi đối chiếu kết quả với nhãn thật. Đây là một cách ước lượng chất lượng mô hình trên dữ liệu huấn luyện.

Trong bộ phân loại scikit-learn dùng trong đồ án, mỗi cây ước lượng xác suất một lớp dựa trên tỷ lệ mẫu huấn luyện thuộc lớp đó tại lá mà mẫu mới đi tới. Khi có trọng số mẫu, tỷ lệ này được tính theo tổng trọng số. Gọi $p_t(c\mid x)$ là xác suất thuộc lớp $c$ do cây thứ $t$ dự đoán cho mẫu $x$. Với $T$ cây, xác suất dự đoán của rừng được tính như sau.

$$
p(c\mid x) = \frac{1}{T}\sum_{t=1}^{T}p_t(c\mid x)
$$

Mô hình chọn lớp có xác suất trung bình cao nhất.

**Ưu điểm và hạn chế**

Dự đoán tổng hợp thường ổn định hơn dự đoán từ một cây riêng lẻ, vì ảnh hưởng của một phép chia nhạy với dữ liệu có thể giảm khi xét kết quả từ nhiều cây. Quá trình xây dựng các cây cũng có thể thực hiện song song. Khi số cây hoặc kích thước mỗi cây tăng, mô hình cần nhiều bộ nhớ hơn và phải duyệt qua nhiều nút hơn để dự đoán. Việc giải thích kết quả chung cũng khó hơn vì đầu ra phụ thuộc vào nhiều đường đi trên các cây khác nhau.

Độ đa dạng giữa các cây còn phụ thuộc vào số đặc trưng được xét tại mỗi nút. Khi thuật toán chỉ xét một nhóm nhỏ, đặc trưng cho phép chia tốt nhất có thể vắng mặt trong nhóm được chọn. Nhờ đó, các đặc trưng khác có cơ hội tham gia phân loại. Nếu nhóm quá nhỏ, thuật toán có thể bỏ qua nhiều phép chia có ích. Vì vậy, số đặc trưng được xét tại mỗi nút cần được cân nhắc cùng với độ sâu và số lượng cây.

**Ví dụ minh họa**

**Lấy mẫu có hoàn lại.** Từ tám flow trong Bảng 2.1, giả sử một cây được huấn luyện với dãy A, A, C, D, D, E, G và H. Flow A và D được chọn hai lần, còn B và F là hai mẫu OOB của cây đó.

**Tổng hợp dự đoán từ ba cây.** Xét flow X đã giới thiệu ở phần cây quyết định, có thời lượng 5,5 giây và 17 gói. X đi đến một nút lá trong mỗi cây. Giả sử mỗi lá này chứa năm mẫu huấn luyện có trọng số bằng nhau. Khi đó, xác suất thuộc lớp *Nghi vấn* mà từng cây trả về được tính từ số mẫu thuộc lớp này trong lá.

- Cây thứ nhất có bốn mẫu nghi vấn trong lá, nên xác suất là $4/5=0{,}80$.
- Cây thứ hai có hai mẫu nghi vấn trong lá, nên xác suất là $2/5=0{,}40$.
- Cây thứ ba cũng có hai mẫu nghi vấn trong lá, nên xác suất là $2/5=0{,}40$.

Áp dụng cách lấy trung bình xác suất của scikit-learn, ta có

$$
P(\mathrm{Nghi\ vấn}\mid X)
= \frac{0{,}80+0{,}40+0{,}40}{3}
\approx 0{,}533
$$

Xác suất trung bình của lớp *Bình thường* là khoảng 0,467. Rừng dự đoán flow X thuộc lớp *Nghi vấn* vì đây là lớp có xác suất trung bình cao hơn.

**c) LightGBM**

**Khái niệm**

LightGBM triển khai phương pháp tăng cường gradient trên cây quyết định (Gradient Boosting Decision Tree, GBDT). Mô hình xây dựng các cây theo thứ tự. Mỗi cây mới đóng góp một phần điều chỉnh vào dự đoán hiện tại. Với phân loại nhị phân, mô hình chuyển điểm dự đoán cuối thành xác suất của lớp dương bằng hàm sigmoid.

**Nguyên lý hoạt động**

**Cập nhật điểm dự đoán.** Quá trình huấn luyện bắt đầu bằng một điểm dự đoán ban đầu. Ở mỗi vòng, thuật toán tính gradient của hàm mất mát rồi dùng thông tin đó để xây dựng cây tiếp theo. Sau khi xây dựng xong, cây mới trả về một giá trị điều chỉnh cho mẫu $x$. Giá trị này được nhân với hệ số học trước khi cộng vào điểm hiện tại.

$$
F_m(x) = F_{m-1}(x) + \eta h_m(x)
$$

Trong đó $F_{m-1}(x)$ là điểm trước vòng thứ $m$, $h_m(x)$ là giá trị tại nút lá mà mẫu $x$ đi tới trong cây thứ $m$ và $\eta$ là hệ số học.

**Vai trò của gradient.** Gọi $p$ là xác suất dự đoán của lớp dương và $y$ là nhãn thật, với $y$ bằng 0 hoặc 1. Khi dùng hàm mất mát logarit và sigmoid hệ số 1, gradient theo điểm dự đoán của một mẫu có trọng số bằng 1 là $p-y$. Dấu của gradient cho biết nên điều chỉnh điểm theo hướng nào để giảm mất mát. Chẳng hạn, gradient âm cho biết việc tăng điểm sẽ làm giảm mất mát. Sau khi điểm được cập nhật, thuật toán tính lại gradient cho vòng tiếp theo.

**Cách tìm điểm chia.** LightGBM gom các giá trị của một đặc trưng vào các khoảng rời rạc và tích lũy thống kê cho từng khoảng. Khi tìm ngưỡng chia, thuật toán xét các ranh giới giữa những khoảng này. Sau khi tìm được phép chia tốt nhất cho từng lá, LightGBM chọn lá có mức cải thiện lớn nhất để tách tiếp. Vì vậy, một nhánh có thể phát triển sâu hơn các nhánh còn lại.

Hai kỹ thuật có thể giúp giảm lượng dữ liệu cần xét khi tìm điểm chia. GOSS giảm số mẫu cần xét, còn EFB giảm số cột đặc trưng phải xử lý.

**GOSS (Gradient-based One-Side Sampling)** giữ nhóm mẫu có độ lớn gradient cao và lấy ngẫu nhiên một phần mẫu từ nhóm có độ lớn gradient thấp. Các mẫu được chọn trong nhóm thứ hai được tăng trọng số đóng góp để đại diện cho nhóm này khi tính mức cải thiện của phép chia.

**Ví dụ về GOSS**

Giả sử có bốn mẫu M1, M2, M3 và M4 cùng mang nhãn dương ($y=1$). Mô hình dự đoán xác suất lớp dương của chúng lần lượt là 0,2, 0,8, 0,9 và 0,95.

1. **Tính độ lớn gradient.** Với M1, độ lớn gradient là $|0{,}2-1|=0{,}8$. Tính tương tự, độ lớn gradient của M2, M3 và M4 lần lượt là 0,2, 0,1 và 0,05.
2. **Chọn mẫu.** Giả sử GOSS giữ M1 vì đây là mẫu có độ lớn gradient cao nhất. Trong ba mẫu còn lại, thuật toán lấy ngẫu nhiên một mẫu. Giả sử lần lấy này chọn M2.
3. **Điều chỉnh trọng số.** M2 được chọn để đại diện cho nhóm ba mẫu có gradient thấp, nên đóng góp của M2 được nhân với hệ số $3/1=3$. Gradient của M2 là $0{,}8-1=-0{,}2$, do đó đóng góp có trọng số là $3\times(-0{,}2)=-0{,}6$. Trong phép ước lượng mức cải thiện của điểm chia này, M1 giữ trọng số ban đầu.

**EFB (Exclusive Feature Bundling)** gộp các đặc trưng hiếm khi cùng nhận giá trị khác 0 trên một mẫu. Mỗi đặc trưng được dành một khoảng mã riêng trong nhóm để thuật toán phân biệt được nguồn gốc của các giá trị.

**Ví dụ về EFB**

Giả sử có hai cột 0–1 để đánh dấu giao thức TCP và UDP. Mỗi flow có giá trị 1 ở tối đa một cột. Một cột gộp có thể biểu diễn ba trường hợp bằng các mã sau.

- Hai cột đều bằng 0 thì dùng mã 0.
- Cột TCP bằng 1 thì dùng mã 1.
- Cột UDP bằng 1 thì dùng mã 2.

Chẳng hạn, mã 2 cho biết cột UDP bằng 1 và cột TCP bằng 0.

**Ưu điểm và hạn chế**

Cách lưu giá trị theo mã khoảng giúp giảm bộ nhớ cần cho dữ liệu huấn luyện. Mô hình có thể học các quan hệ phức tạp trong dữ liệu dạng bảng bằng cách tích lũy những điều chỉnh qua nhiều vòng. Với dữ liệu ít, một nhánh có thể phát triển sâu chỉ để mô tả một nhóm nhỏ mẫu. Các giới hạn về số lá và số mẫu tối thiểu trong lá giúp kiểm soát độ phức tạp. Hệ số học nhỏ làm mỗi cây thay đổi điểm ít hơn, vì vậy mô hình thường cần thêm vòng tăng cường để đạt mức điều chỉnh tương đương.

**Ví dụ minh họa cách cộng điểm qua hai vòng**

Xét flow X có thời lượng 5,5 giây và 17 gói đã dùng trong phần cây quyết định và Random Forest. Để minh họa cách tính điểm, giả sử mô hình có các giá trị sau.

- Điểm ban đầu của flow X là 0.
- Hệ số học là 0,25.
- Giá trị tại lá của cây thứ nhất và cây thứ hai mà X đi tới lần lượt là 0,8 và 0,5.

**Tính điểm sau mỗi vòng.** Áp dụng công thức cập nhật điểm cho hai cây.

$$
F_1(X) = 0 + 0{,}25 \times 0{,}8 = 0{,}20
$$

$$
F_2(X) = 0{,}20 + 0{,}25 \times 0{,}5 = 0{,}325
$$

**Từ điểm đến nhãn dự đoán.** Mô hình dùng hàm sigmoid với hệ số 1 để chuyển điểm $F$ thành xác suất $p=1/(1+e^{-F})$. Sau vòng thứ nhất, điểm 0,20 tương ứng với xác suất khoảng 55,0%. Sau vòng thứ hai, điểm 0,325 tương ứng với xác suất khoảng 58,1%. Xác suất cuối vượt ngưỡng giả định 50%, nên mô hình dự đoán flow X thuộc lớp *Nghi vấn*. Hình 2.4 minh họa hai lần cập nhật điểm và kết quả cuối cùng.

<p align="center">
  <img src="reports/figures/lightgbm_score_example.png" alt="Điểm giả định của flow X tăng từ 0 lên 0,20 rồi 0,325, ứng với xác suất nghi vấn khoảng 58,1 phần trăm" width="560">
</p>

*Hình 2.4. Minh họa cách tính điểm dự đoán của LightGBM qua hai vòng tăng cường.*

## 2.2. Ứng dụng học máy vào phát hiện DDoS và SSH Brute Force

### 2.2.1. Biểu diễn lưu lượng và xác định bài toán

Luồng mạng (flow) là tập hợp các gói tin có chung thuộc tính tại một điểm quan sát trong một khoảng thời gian. Với lưu lượng TCP hoặc UDP, một cách nhận dạng thông dụng là dùng bộ năm trường gồm địa chỉ IP nguồn, địa chỉ IP đích, cổng nguồn, cổng đích và giao thức vận chuyển. Khi xây dựng flow hai chiều, bộ thu quy các gói đi và về vào cùng một bản ghi rồi tính thống kê riêng theo mỗi chiều. Thời điểm đóng flow cũng là một phần của quy tắc thu thập vì nó quyết định nhóm gói nào được tính chung.

Các đặc trưng của một flow có thể gồm thời lượng, số gói, số byte và khoảng thời gian giữa các gói. Hai flow có cùng số gói vẫn có thể khác nhau về tốc độ trao đổi hoặc lượng dữ liệu đi theo mỗi chiều. Nhóm sử dụng flow làm đơn vị phân tích vì có thể trích xuất các thống kê này từ lưu lượng quan sát được và đối chiếu với cấu trúc mẫu trong bộ dữ liệu huấn luyện. Mỗi mẫu huấn luyện gồm một nhóm giá trị đặc trưng của flow và một nhãn đã biết.

Hình 2.5 dùng bốn gói tin giả định trong cùng một kết nối. Bộ thu gom các gói thành một bản ghi flow, tính thời lượng từ gói đầu đến gói cuối và cộng số gói, số byte theo từng chiều. Sau đó, các cột đặc trưng được chọn để tạo hàng dữ liệu đầu vào cho mô hình.

<p align="center">
  <img src="reports/figures/packet_flow_features_example.png" alt="Bốn gói tin được gom thành một flow hai chiều. Từ bản ghi flow, mô hình nhận thời lượng, số gói và số byte theo từng chiều" width="560">
</p>

*Hình 2.5. Ví dụ tổng hợp gói tin thành flow hai chiều và chọn đặc trưng đầu vào.*

Đồ án xây dựng hai bài toán phân loại. Nhánh DDoS sử dụng dữ liệu CIC-DDoS2019 để phân biệt flow bình thường với flow thuộc lớp DDoS. Nhánh SSH sử dụng các nhãn BENIGN và SSH-Patator trong CICIDS2017 để phân biệt flow bình thường với flow thuộc lớp SSH Brute Force. Hai nhánh dùng chung đơn vị phân tích nhưng có thể sử dụng những tập đặc trưng khác nhau.

Với SSH, dữ liệu mà bộ thu mạng quan sát được gồm thông tin kết nối và các thống kê về quá trình trao đổi. Kết quả xác thực nằm trong kênh được mã hóa. Nhật ký xác thực ở máy chủ có thể cho biết từng lần xác thực thất bại, trong khi đầu ra của mô hình là nhãn dự đoán cho một flow. Một kết nối có thể ghi nhận nhiều lần xác thực, nên hai nguồn dữ liệu phản ánh những đơn vị khác nhau.

### 2.2.2. Lựa chọn mô hình và quy trình xử lý

**a) Lựa chọn mô hình**

Nhóm chọn Random Forest và LightGBM vì cả hai có thể kết hợp nhiều đặc trưng của flow trong quá trình phân loại. Random Forest tổng hợp dự đoán từ các cây được xây dựng với yếu tố ngẫu nhiên. LightGBM bổ sung cây qua từng vòng để điều chỉnh dự đoán. Hai thuật toán được đặt trong cùng điều kiện dữ liệu ở mỗi nhánh để so sánh kết quả của hai cách xây dựng mô hình.

**b) Quy trình xây dựng mô hình**

Hình 2.6 mô tả năm bước từ chuẩn bị dữ liệu đến đánh giá mô hình cho từng nhánh phát hiện.

<p align="center">
  <img src="reports/figures/ml_training_workflow.png" alt="Quy trình từ thu thập và tiền xử lý flow đến chia dữ liệu, huấn luyện trên tập huấn luyện và đánh giá trên tập kiểm tra" width="560">
</p>

*Hình 2.6. Quy trình huấn luyện và đánh giá mô hình cho mỗi nhánh phát hiện. (Phỏng theo mục 2.3 trong báo cáo của Nguyễn Vinh Quang.)*

1. **Thu thập dữ liệu.** Trước hết cần xác định mỗi mẫu dữ liệu biểu diễn đối tượng nào và nhãn nào sẽ được dự đoán. Trong đồ án, mỗi mẫu là một bản ghi flow có nhãn. Nhãn cho biết flow thuộc lớp bình thường hay lớp tấn công đang xét ở nhánh DDoS hoặc SSH. Nhờ có nhãn, thuật toán có dữ liệu để học cách phân biệt hai lớp và người đánh giá có căn cứ để kiểm tra dự đoán.
2. **Tiền xử lý.** Các bản ghi được kiểm tra kiểu dữ liệu, giá trị thiếu và giá trị không hợp lệ theo các quy tắc đã xác định. Chẳng hạn, cột chứa số gói cần được chuyển về dạng số. Nhãn được quy về hai lớp của từng bài toán. Các cột đầu vào được chọn theo danh sách đã xác định, dựa trên ý nghĩa của đặc trưng và khả năng tính lại khi hệ thống vận hành.
3. **Phân chia dữ liệu.** Tập huấn luyện dùng để xây dựng mô hình, còn tập kiểm tra dành cho đánh giá. Chia có phân tầng giúp giữ tỷ lệ giữa hai lớp gần với tỷ lệ trong dữ liệu ban đầu. Nếu cần ước lượng tham số cho một phép tiền xử lý, chẳng hạn tính giá trị trung vị để điền giá trị thiếu, việc ước lượng được thực hiện sau khi chia và chỉ dùng tập huấn luyện. Tập kiểm tra được xử lý bằng chính tham số đã xác định từ tập huấn luyện.
4. **Huấn luyện mô hình.** Thuật toán nhận các đặc trưng đầu vào và nhãn của tập huấn luyện để xây dựng mô hình. Trong từng nhánh, Random Forest và LightGBM học trên cùng tập huấn luyện. Danh sách đặc trưng và thứ tự của chúng được lưu cùng mô hình để xác định cấu trúc đầu vào khi dự đoán.
5. **Đánh giá mô hình.** Mô hình đã huấn luyện dự đoán nhãn cho các flow trong tập kiểm tra. Các nhãn dự đoán được đối chiếu với nhãn thật để xác định trường hợp phát hiện đúng, cảnh báo nhầm và bỏ sót. Hai thuật toán được so sánh trên cùng tập kiểm tra của từng nhánh.

Khi đưa mô hình vào hệ thống, đặc trưng thu được cần thống nhất với đặc trưng lúc huấn luyện về ý nghĩa, đơn vị đo và vị trí trong đầu vào. Chẳng hạn, cùng là số gói theo một chiều, giá trị của cột này phụ thuộc vào quy ước xác định chiều và điều kiện đóng flow. Nếu một trao đổi được chia thành nhiều flow ngắn, số gói và thời lượng của từng bản ghi có thể khác với cách giữ các gói trong cùng một flow. Đây là một yếu tố cần xem xét khi diễn giải sự khác biệt giữa kết quả trên tập kiểm tra và kết quả quan sát trong mạng thử nghiệm.

### 2.2.3. Các tiêu chí đánh giá

Hiệu quả của mô hình được đánh giá bằng cách đối chiếu nhãn dự đoán với nhãn thật trên tập kiểm tra. Đồ án quy ước lớp tấn công là lớp dương và lớp bình thường là lớp âm.

**Bảng 2.2. Ma trận nhầm lẫn của bài toán phân loại nhị phân**

| Nhãn thật | Dự đoán bình thường | Dự đoán tấn công |
| --- | --- | --- |
| Bình thường | TN | FP |
| Tấn công | FN | TP |

Bốn ký hiệu trong ma trận và các công thức được hiểu như sau.

- **TP (True Positive).** Số flow tấn công được dự đoán đúng là tấn công.
- **TN (True Negative).** Số flow bình thường được dự đoán đúng là bình thường.
- **FP (False Positive).** Số flow bình thường bị dự đoán là tấn công, tức cảnh báo nhầm.
- **FN (False Negative).** Số flow tấn công bị dự đoán là bình thường, tức bỏ sót tấn công.

Mỗi flow được đếm một lần trong ma trận. Trên bảng điều khiển, một cảnh báo có thể tổng hợp nhiều flow bị đánh dấu trong cùng một đợt xử lý.

**Accuracy (độ chính xác tổng thể)** là tỷ lệ dự đoán đúng trên toàn bộ tập kiểm tra.

$$
\mathrm{Accuracy} = \frac{TP+TN}{TP+TN+FP+FN}
$$

**Precision (độ chuẩn xác)** là tỷ lệ flow mang nhãn tấn công trong số các flow mà mô hình dự đoán là tấn công. Giá trị này giảm khi số cảnh báo nhầm tăng với cùng số flow phát hiện đúng.

$$
\mathrm{Precision} = \frac{TP}{TP+FP}
$$

**Recall (độ bao phủ)** là tỷ lệ flow tấn công được mô hình phát hiện trên tổng số flow thực sự mang nhãn tấn công. Recall giảm khi số flow bị bỏ sót tăng với cùng một tập kiểm tra.

$$
\mathrm{Recall} = \frac{TP}{TP+FN}
$$

**F1-score** là trung bình điều hòa của Precision và Recall. Chỉ số này phản ánh đồng thời khả năng phát hiện tấn công và độ chuẩn xác của dự đoán lớp tấn công.

$$
F_1 = \frac{2\,\mathrm{Precision}\,\mathrm{Recall}}{\mathrm{Precision}+\mathrm{Recall}}
= \frac{2TP}{2TP+FP+FN}
$$

**False Positive Rate (FPR)** là tỷ lệ flow bình thường bị cảnh báo nhầm. Mẫu số của chỉ số này là tổng số flow bình thường trong tập kiểm tra.

$$
\mathrm{FPR} = \frac{FP}{FP+TN}
$$

**False Negative Rate (FNR)** là tỷ lệ flow tấn công bị bỏ sót. Với cùng một tập kiểm tra có mẫu tấn công, FNR bằng $1-\mathrm{Recall}$.

$$
\mathrm{FNR} = \frac{FN}{FN+TP}
$$

Các chỉ số cần được đọc cùng với số lượng mẫu của từng lớp. Ví dụ, nếu 99 trong 100 flow là bình thường, một mô hình xếp tất cả flow vào lớp bình thường sẽ đạt Accuracy 99% nhưng bỏ sót flow tấn công duy nhất. Vì vậy, khi so sánh hai thuật toán, nhóm xem đồng thời Precision, Recall, F1-score và các giá trị FP, FN trong ma trận nhầm lẫn.

Kết quả trên tập kiểm tra phản ánh hiệu quả trong phạm vi dữ liệu và cách chia đã sử dụng. Khi nhiều flow phát sinh từ cùng một phiên thu hoặc kịch bản, phép chia ngẫu nhiên có phân tầng vẫn có thể đưa những flow tương tự vào cả hai tập. Do đó, cần thêm kết quả trên môi trường triển khai để xem mô hình hoạt động ra sao với những flow do bộ thu của đồ án tạo ra. Trong một lượt chạy, tỷ lệ flow bị đánh dấu chỉ mô tả phần lưu lượng mà mô hình dự đoán thuộc lớp tấn công. Để tính Accuracy hoặc Recall cho lượt đó, cần có nhãn đối chứng tương ứng với từng flow.

## 2.3. Kết chương

Chương 2 đã giới thiệu khái niệm, ứng dụng và các dạng học máy, trong đó học có giám sát là cơ sở để xây dựng mô hình phân loại từ dữ liệu có nhãn. Từ nguyên lý của cây quyết định, chương làm rõ cách Random Forest và LightGBM sử dụng nhiều cây để đưa ra dự đoán. Khi áp dụng vào phát hiện DDoS và SSH Brute Force, các đặc trưng của flow được dùng làm đầu vào để mô hình phân loại lưu lượng. Chương cũng trình bày vai trò của tập huấn luyện và tập kiểm tra, đồng thời giải thích các chỉ số dùng để đánh giá khả năng phát hiện tấn công và mức độ cảnh báo nhầm.
