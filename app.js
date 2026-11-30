$(document).ready(function () {
    // =========================================================================
    // 1. TRẠNG THÁI ỨNG DỤNG & CẤU HÌNH BẢO MẬT
    // =========================================================================
    const PBKDF2_ITERATIONS = 310000; // Chuẩn khuyến nghị OWASP cho PBKDF2-SHA256
    const AUTO_LOCK_SECONDS = 300;    // Tự động khóa sau 5 phút (300 giây)

    let state = {
        vaultName: 'SavePassword',
        accounts: [],
        masterPassword: null,  // Dùng tạm trong phiên để re-encrypt khi lưu file
        recoveryKey: null,     // Mã khôi phục 24 ký tự
        fileHandle: null,      // FileSystemFileHandle (Chrome/Edge File System Access API)
        rawLoadedJson: null,   // Nội dung file JSON vừa chọn
        currentCategory: 'All',
        searchQuery: '',
        lockCountdown: AUTO_LOCK_SECONDS,
        timerInterval: null,
        hasUnsavedChanges: false
    };

    // Cảnh báo người dùng nếu tắt tab/trình duyệt khi có thay đổi chưa lưu ra file
    window.addEventListener('beforeunload', function (e) {
        if (state.hasUnsavedChanges && state.masterPassword) {
            e.preventDefault();
            e.returnValue = 'Bạn có dữ liệu mới chưa được lưu ra file JSON. Bạn có chắc muốn thoát?';
            return e.returnValue;
        }
    });

    // =========================================================================
    // 2. MODULE MÃ HÓA WEB CRYPTO API (AES-256-GCM + PBKDF2-SHA256)
    // =========================================================================
    const CryptoModule = {
        bufToBase64: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))),
        base64ToBuf: (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0)),

        // Dẫn xuất khóa 256-bit từ Password/RecoveryKey + Salt
        async deriveKey(secret, salt) {
            const enc = new TextEncoder();
            const keyMaterial = await window.crypto.subtle.importKey(
                'raw',
                enc.encode(secret),
                { name: 'PBKDF2' },
                false,
                ['deriveKey']
            );
            return window.crypto.subtle.deriveKey(
                {
                    name: 'PBKDF2',
                    salt: salt,
                    iterations: PBKDF2_ITERATIONS,
                    hash: 'SHA-256'
                },
                keyMaterial,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
        },

        // Mã hóa chuỗi JSON bằng AES-256-GCM
        async encryptData(plainObj, secret) {
            const enc = new TextEncoder();
            const salt = window.crypto.getRandomValues(new Uint8Array(16));
            const iv = window.crypto.getRandomValues(new Uint8Array(12));
            const key = await this.deriveKey(secret, salt);

            const ciphertext = await window.crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: iv },
                key,
                enc.encode(JSON.stringify(plainObj))
            );

            return {
                salt: this.bufToBase64(salt),
                iv: this.bufToBase64(iv),
                ciphertext: this.bufToBase64(ciphertext)
            };
        },

        // Giải mã AES-256-GCM
        async decryptData(encryptedBlock, secret) {
            const dec = new TextDecoder();
            const salt = this.base64ToBuf(encryptedBlock.salt);
            const iv = this.base64ToBuf(encryptedBlock.iv);
            const ciphertext = this.base64ToBuf(encryptedBlock.ciphertext);

            const key = await this.deriveKey(secret, salt);
            const decrypted = await window.crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: iv },
                key,
                ciphertext
            );

            return JSON.parse(dec.decode(decrypted));
        },

        // Sinh Recovery Key ngẫu nhiên chuẩn CSPRNG
        generateRecoveryKey() {
            const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
            const randomValues = new Uint32Array(24);
            window.crypto.getRandomValues(randomValues);
            let key = '';
            for (let i = 0; i < 24; i++) {
                if (i > 0 && i % 4 === 0) key += '-';
                key += chars[randomValues[i] % chars.length];
            }
            return key;
        },

        // Đóng gói cấu trúc file JSON Vault
        async buildVaultFileObject() {
            const payloadForMaster = {
                vaultName: state.vaultName,
                updatedAt: new Date().toISOString(),
                recoveryKey: state.recoveryKey,
                accounts: state.accounts
            };
            const payloadForRecovery = {
                vaultName: state.vaultName,
                updatedAt: new Date().toISOString(),
                accounts: state.accounts
            };

            const masterEncrypted = await this.encryptData(payloadForMaster, state.masterPassword);
            const recoveryEncrypted = await this.encryptData(payloadForRecovery, state.recoveryKey);

            return {
                app: 'SavePassword',
                version: '1.1',
                kdf: 'PBKDF2-SHA256',
                iterations: PBKDF2_ITERATIONS,
                cipher: 'AES-256-GCM',
                updatedAt: payloadForMaster.updatedAt,
                masterVault: masterEncrypted,
                recoveryVault: recoveryEncrypted
            };
        }
    };

    // =========================================================================
    // 3. TIỆN ÍCH GIAO DIỆN & BẢO MẬT PHIÊN LÀM VIỆC
    // =========================================================================
    function showToast(msg, type = 'info') {
        const toast = $(`<div class="toast ${type}">${msg}</div>`);
        $('#toast-container').append(toast);
        setTimeout(() => toast.fadeOut(300, () => toast.remove()), 3500);
    }

    function escapeHtml(text) {
        if (!text) return '';
        return $('<div>').text(text).html();
    }

    function resetAutoLockTimer() {
        state.lockCountdown = AUTO_LOCK_SECONDS;
    }

    function startAutoLockWatcher() {
        if (state.timerInterval) clearInterval(state.timerInterval);
        $(document).on('mousemove keydown click', resetAutoLockTimer);

        state.timerInterval = setInterval(() => {
            state.lockCountdown--;
            const mins = String(Math.floor(state.lockCountdown / 60)).padStart(2, '0');
            const secs = String(state.lockCountdown % 60).padStart(2, '0');
            $('#lock-timer').text(`${mins}:${secs}`);

            if (state.lockCountdown <= 0) {
                lockVault();
                showToast('Vault đã tự động khóa sau 5 phút không hoạt động.', 'warning');
            }
        }, 1000);
    }

    function lockVault() {
        clearInterval(state.timerInterval);
        state.accounts = [];
        state.masterPassword = null;
        state.recoveryKey = null;
        state.fileHandle = null;
        state.rawLoadedJson = null;
        state.hasUnsavedChanges = false;

        $('#account-list').empty();
        $('#login-master-pass').val('');
        $('#app-screen').addClass('hidden');
        $('#auth-screen').removeClass('hidden');
        updateSyncStatusUI();
    }

    function updateSyncStatusUI() {
        const badge = $('#file-sync-status');
        badge.removeClass('connected unsaved');
        if (state.fileHandle) {
            badge.addClass('connected').html('<i class="fa-solid fa-circle"></i> Tự động ghi trực tiếp vào file');
        } else if (state.hasUnsavedChanges) {
            badge.addClass('unsaved').html('<i class="fa-solid fa-triangle-exclamation"></i> Có thay đổi chưa lưu! Hãy bấm Backup JSON');
        } else {
            badge.html('<i class="fa-solid fa-circle"></i> Chế độ lưu thủ công');
        }
    }

    // Hàm tự động đồng bộ xuống ổ cứng ngay sau khi Thêm / Sửa / Xóa / Import
    async function autoPersistChanges(actionSuccessMsg) {
        if (state.fileHandle) {
            const saved = await saveToDisk(true);
            if (saved) {
                state.hasUnsavedChanges = false;
                updateSyncStatusUI();
                showToast(`${actionSuccessMsg} & đã tự động ghi vào file!`, 'success');
                return;
            }
        }
        // Nếu trình duyệt không hỗ trợ ghi trực tiếp (hoặc người dùng mở file qua drag-drop)
        state.hasUnsavedChanges = true;
        updateSyncStatusUI();
        showToast(`${actionSuccessMsg}! Hãy bấm "Lưu trực tiếp File" hoặc "Backup JSON" trước khi tắt trình duyệt.`, 'warning');
    }

    // =========================================================================
    // 4. XỬ LÝ MÀN HÌNH ĐĂNG NHẬP / TẠO VAULT / KHÔI PHỤC
    // =========================================================================
    $('.tab-btn').click(function () {
        $('.tab-btn').removeClass('active');
        $(this).addClass('active');
        $('.tab-content').removeClass('active');
        $('#' + $(this).data('tab')).addClass('active');
    });

    $(document).on('click', '.toggle-pass', function () {
        const input = $($(this).data('target'));
        const isPass = input.attr('type') === 'password';
        input.attr('type', isPass ? 'text' : 'password');
        $(this).toggleClass('fa-eye fa-eye-slash');
    });

    // Chọn file theo cách truyền thống (<input type="file">)
    $('#drop-area').click(() => $('#vault-file-input').click());
    $('#vault-file-input').change(function (e) {
        const file = e.target.files[0];
        if (!file) return;
        $('#selected-file-name').text(file.name + ' (Chế độ thủ công)');
        state.fileHandle = null;

        const reader = new FileReader();
        reader.onload = (ev) => {
            try {
                state.rawLoadedJson = JSON.parse(ev.target.result);
                showToast('Đã nạp file Vault. Nhập Master Password để mở.');
            } catch {
                showToast('File không đúng định dạng JSON!', 'error');
            }
        };
        reader.readAsText(file);
    });

    // Chọn file qua File System Access API (Chrome / Edge để ghi trực tiếp)
    $('#btn-open-fsa').click(async function () {
        if (!('showOpenFilePicker' in window)) {
            showToast('Trình duyệt của bạn không hỗ trợ ghi trực tiếp. Hãy chọn file thủ công bên dưới.', 'error');
            return;
        }
        try {
            const [handle] = await window.showOpenFilePicker({
                types: [{ description: 'Vault JSON File', accept: { 'application/json': ['.json'] } }]
            });
            const file = await handle.getFile();
            const text = await file.text();
            state.rawLoadedJson = JSON.parse(text);
            state.fileHandle = handle;
            $('#selected-file-name').text(file.name + ' (Đã liên kết ghi trực tiếp)');
            showToast('Đã liên kết file thành công! Nhập Master Password để mở.', 'success');
        } catch (err) {
            if (err.name !== 'AbortError') showToast('Không thể mở file: ' + err.message, 'error');
        }
    });

    // Mở & Giải mã Vault
    $('#btn-unlock-vault').click(async function () {
        const pass = $('#login-master-pass').val();
        if (!state.rawLoadedJson) return showToast('Vui lòng chọn file vault.json trước!', 'error');
        if (!pass) return showToast('Vui lòng nhập Master Password!', 'error');

        try {
            const decrypted = await CryptoModule.decryptData(state.rawLoadedJson.masterVault, pass);
            state.vaultName = decrypted.vaultName || 'MyVault';
            state.accounts = decrypted.accounts || [];
            state.masterPassword = pass;
            state.recoveryKey = decrypted.recoveryKey || CryptoModule.generateRecoveryKey();
            state.hasUnsavedChanges = false;

            enterDashboard();
            showToast('Mở khóa Vault thành công!', 'success');
        } catch (e) {
            showToast('Sai Master Password hoặc file Vault bị hỏng!', 'error');
        }
    });

    // Tạo Vault mới
    $('#btn-create-vault').click(async function () {
        const name = $('#new-vault-name').val().trim() || 'MyVault';
        const pass = $('#new-master-pass').val();
        const confirm = $('#confirm-master-pass').val();

        if (pass.length < 8) return showToast('Master Password phải từ 8 ký tự trở lên!', 'error');
        if (pass !== confirm) return showToast('Mật khẩu xác nhận không khớp!', 'error');

        state.vaultName = name;
        state.accounts = [];
        state.masterPassword = pass;
        state.recoveryKey = CryptoModule.generateRecoveryKey();
        state.hasUnsavedChanges = false;

        if ('showSaveFilePicker' in window) {
            try {
                state.fileHandle = await window.showSaveFilePicker({
                    suggestedName: `${name}.json`,
                    types: [{ description: 'Encrypted Vault JSON', accept: { 'application/json': ['.json'] } }]
                });
                await saveToDisk(true);
            } catch {
                await downloadBackupJson();
            }
        } else {
            await downloadBackupJson();
        }

        enterDashboard();
        $('#display-recovery-key').text(state.recoveryKey);
        $('#recovery-modal').removeClass('hidden');
    });

    // Khôi phục Vault bằng Recovery Key
    $('#btn-recover-vault').click(async function () {
        const file = $('#recover-file-input')[0].files[0];
        const recKey = $('#input-recovery-key').val().trim().toUpperCase();
        const newPass = $('#recover-new-pass').val();

        if (!file) return showToast('Vui lòng chọn file Vault!', 'error');
        if (!recKey) return showToast('Vui lòng nhập Recovery Key!', 'error');
        if (newPass.length < 8) return showToast('Mật khẩu mới phải tối thiểu 8 ký tự!', 'error');

        const text = await file.text();
        try {
            const jsonObj = JSON.parse(text);
            const decrypted = await CryptoModule.decryptData(jsonObj.recoveryVault, recKey);

            state.vaultName = decrypted.vaultName;
            state.accounts = decrypted.accounts || [];
            state.masterPassword = newPass;
            state.recoveryKey = recKey;
            state.hasUnsavedChanges = false;

            enterDashboard();
            await downloadBackupJson();
            showToast('Khôi phục thành công! File Vault với mật khẩu mới đã được tải về.', 'success');
        } catch {
            showToast('Recovery Key không chính xác hoặc file không hợp lệ!', 'error');
        }
    });

    function enterDashboard() {
        $('#display-vault-name').text(state.vaultName);
        $('#auth-screen').addClass('hidden');
        $('#app-screen').removeClass('hidden');
        updateSyncStatusUI();
        resetAutoLockTimer();
        startAutoLockWatcher();
        renderAccounts();
    }

    // =========================================================================
    // 5. LƯU TRỮ FILE TRỰC TIẾP, BACKUP, IMPORT & XUẤT EXCEL
    // =========================================================================
    async function saveToDisk(silent = false) {
        const vaultObj = await CryptoModule.buildVaultFileObject();
        const jsonString = JSON.stringify(vaultObj, null, 2);

        if (state.fileHandle) {
            try {
                const writable = await state.fileHandle.createWritable();
                await writable.write(jsonString);
                await writable.close();
                state.hasUnsavedChanges = false;
                updateSyncStatusUI();
                if (!silent) showToast('Đã lưu trực tiếp vào file JSON trên máy!', 'success');
                return true;
            } catch (err) {
                showToast('Lỗi ghi trực tiếp: ' + err.message, 'error');
            }
        }
        return false;
    }

    async function downloadBackupJson() {
        const vaultObj = await CryptoModule.buildVaultFileObject();
        const blob = new Blob([JSON.stringify(vaultObj, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        const dateStr = new Date().toISOString().slice(0, 10);
        a.href = url;
        a.download = `${state.vaultName}_backup_${dateStr}.json`;
        a.click();
        URL.revokeObjectURL(url);

        state.hasUnsavedChanges = false;
        updateSyncStatusUI();
        showToast('Đã tải xuống file Backup JSON mã hóa!', 'success');
    }

    // Nút Lưu trực tiếp file
    $('#btn-save-direct').click(async function () {
        if (!state.fileHandle && 'showSaveFilePicker' in window) {
            try {
                state.fileHandle = await window.showSaveFilePicker({
                    suggestedName: `${state.vaultName}.json`,
                    types: [{ description: 'Encrypted Vault JSON', accept: { 'application/json': ['.json'] } }]
                });
            } catch {
                return;
            }
        }
        const saved = await saveToDisk(false);
        if (!saved) await downloadBackupJson();
    });

    // Nút Backup Manual
    $('#btn-backup-json').click(downloadBackupJson);

    // Import & Đồng bộ nhiều máy
    $('#btn-import-merge').click(() => $('#import-json-input').click());
    $('#import-json-input').change(async function (e) {
        const file = e.target.files[0];
        if (!file) return;
        const pass = prompt('Nhập Master Password của file Vault muốn Import:');
        if (!pass) return;

        try {
            const text = await file.text();
            const jsonObj = JSON.parse(text);
            const decrypted = await CryptoModule.decryptData(jsonObj.masterVault, pass);
            const incoming = decrypted.accounts || [];

            let added = 0, updated = 0;
            incoming.forEach(item => {
                const idx = state.accounts.findIndex(a => a.id === item.id);
                if (idx === -1) {
                    state.accounts.push(item);
                    added++;
                } else if (new Date(item.updatedAt) > new Date(state.accounts[idx].updatedAt)) {
                    state.accounts[idx] = item;
                    updated++;
                }
            });

            renderAccounts();
            await autoPersistChanges(`Đồng bộ hoàn tất (+${added} mới, ${updated} cập nhật)`);
        } catch {
            showToast('Không thể giải mã file Import. Kiểm tra lại mật khẩu!', 'error');
        }
        $(this).val('');
    });

    // Xuất Excel (.xlsx)
    $('#btn-export-excel').click(function () {
        if (state.accounts.length === 0) return showToast('Vault trống, không có dữ liệu để xuất!', 'error');
        if (!confirm('CẢNH BÁO BẢO MẬT: File Excel xuất ra sẽ chứa mật khẩu dạng văn bản thuần (không mã hóa). Bạn có chắc chắn muốn xuất?')) return;

        const rows = state.accounts.map(acc => ({
            'Danh mục': acc.category,
            'Tiêu đề': acc.title,
            'Username': acc.username,
            'Password': acc.password,
            'URL / Host': acc.url,
            'Ghi chú': acc.notes,
            'Cập nhật lần cuối': acc.updatedAt
        }));

        const worksheet = XLSX.utils.json_to_sheet(rows);
        const workbook = XLSX.utils.book_new();
        XLSX.utils.book_append_sheet(workbook, worksheet, 'Passwords');
        XLSX.writeFile(workbook, `${state.vaultName}_Export.xlsx`);
        showToast('Đã xuất file Excel thành công!', 'success');
    });

    // Xem Recovery Key
    $('#btn-show-recovery').click(function () {
        $('#display-recovery-key').text(state.recoveryKey);
        $('#recovery-modal').removeClass('hidden');
    });

    $('#btn-copy-recovery').click(function () {
        navigator.clipboard.writeText(state.recoveryKey);
        showToast('Đã copy Recovery Key vào Clipboard!', 'success');
    });

    $('#btn-lock-now').click(function () {
        if (state.hasUnsavedChanges) {
            if (!confirm('Bạn có thay đổi chưa lưu ra file! Nếu khóa ngay bây giờ, dữ liệu mới thêm sẽ bị mất. Bạn vẫn muốn khóa?')) {
                return;
            }
        }
        lockVault();
    });

    // =========================================================================
    // 6. QUẢN LÝ TÀI KHOẢN (THÊM / SỬA / XÓA / TÌM KIẾM / LỌC / COPY)
    // =========================================================================
    function renderAccounts() {
        const categories = ['All', 'Server', 'Database', 'Website', 'Email', 'Software'];
        categories.forEach(cat => {
            const count = cat === 'All'
                ? state.accounts.length
                : state.accounts.filter(a => a.category === cat).length;
            $(`#count-${cat}`).text(count);
        });

        const filtered = state.accounts.filter(acc => {
            const matchCat = state.currentCategory === 'All' || acc.category === state.currentCategory;
            const q = state.searchQuery.toLowerCase();
            const matchSearch = !q ||
                acc.title.toLowerCase().includes(q) ||
                acc.username.toLowerCase().includes(q) ||
                (acc.url && acc.url.toLowerCase().includes(q)) ||
                (acc.notes && acc.notes.toLowerCase().includes(q));
            return matchCat && matchSearch;
        });

        const tbody = $('#account-list');
        tbody.empty();

        if (filtered.length === 0) {
            $('#empty-state').removeClass('hidden');
            return;
        }
        $('#empty-state').addClass('hidden');

        filtered.forEach(acc => {
            const row = $(`
                <tr data-id="${acc.id}">
                    <td><span class="cat-tag cat-${acc.category}">${acc.category}</span></td>
                    <td><strong>${escapeHtml(acc.title)}</strong></td>
                    <td>
                        <span>${escapeHtml(acc.username)}</span>
                        <button class="action-icon btn-copy-user" title="Copy Username"><i class="fa-regular fa-copy"></i></button>
                    </td>
                    <td>
                        <div class="pass-cell">
                            <span class="pass-mask" data-visible="false">••••••••••••</span>
                            <button class="action-icon btn-toggle-row-pass" title="Ẩn/Hiện Password"><i class="fa-solid fa-eye"></i></button>
                            <button class="action-icon btn-copy-pass" title="Copy Password"><i class="fa-regular fa-copy"></i></button>
                        </div>
                    </td>
                    <td>${escapeHtml(acc.url || '-')}</td>
                    <td>
                        <button class="action-icon btn-edit" title="Sửa"><i class="fa-solid fa-pen"></i></button>
                        <button class="action-icon delete btn-delete" title="Xóa"><i class="fa-solid fa-trash"></i></button>
                    </td>
                </tr>
            `);
            tbody.append(row);
        });
    }

    $('.category-nav li').click(function () {
        $('.category-nav li').removeClass('active');
        $(this).addClass('active');
        state.currentCategory = $(this).data('category');
        renderAccounts();
    });

    $('#search-input').on('input', function () {
        state.searchQuery = $(this).val();
        renderAccounts();
    });

    $('#btn-add-account').click(function () {
        $('#modal-title').text('Thêm Tài Khoản Mới');
        $('#acc-id').val('');
        $('#acc-category').val(state.currentCategory === 'All' ? 'Website' : state.currentCategory);
        $('#acc-title, #acc-url, #acc-username, #acc-password, #acc-notes').val('');
        $('#account-modal').removeClass('hidden');
    });

    $(document).on('click', '.btn-edit', function () {
        const id = $(this).closest('tr').data('id');
        const acc = state.accounts.find(a => a.id === id);
        if (!acc) return;

        $('#modal-title').text('Chỉnh Sửa Tài Khoản');
        $('#acc-id').val(acc.id);
        $('#acc-category').val(acc.category);
        $('#acc-title').val(acc.title);
        $('#acc-url').val(acc.url);
        $('#acc-username').val(acc.username);
        $('#acc-password').val(acc.password);
        $('#acc-notes').val(acc.notes);
        $('#account-modal').removeClass('hidden');
    });

    // Lưu tài khoản (Thêm / Cập nhật) + Tự động lưu file
    $('#btn-save-account').click(async function () {
        const id = $('#acc-id').val();
        const title = $('#acc-title').val().trim();
        const username = $('#acc-username').val().trim();
        const password = $('#acc-password').val();

        if (!title || !username || !password) {
            return showToast('Vui lòng điền đầy đủ Tiêu đề, Username và Password!', 'error');
        }

        const accountData = {
            id: id || crypto.randomUUID(),
            category: $('#acc-category').val(),
            title: title,
            url: $('#acc-url').val().trim(),
            username: username,
            password: password,
            notes: $('#acc-notes').val().trim(),
            updatedAt: new Date().toISOString()
        };

        let msg = '';
        if (id) {
            const index = state.accounts.findIndex(a => a.id === id);
            state.accounts[index] = accountData;
            msg = 'Đã cập nhật tài khoản';
        } else {
            state.accounts.unshift(accountData);
            msg = 'Đã thêm tài khoản mới';
        }

        $('#account-modal').addClass('hidden');
        renderAccounts();
        await autoPersistChanges(msg);
    });

    // Xóa tài khoản + Tự động lưu file
    $(document).on('click', '.btn-delete', async function () {
        const id = $(this).closest('tr').data('id');
        if (!confirm('Bạn có chắc chắn muốn xóa tài khoản này?')) return;
        state.accounts = state.accounts.filter(a => a.id !== id);
        renderAccounts();
        await autoPersistChanges('Đã xóa tài khoản');
    });

    $(document).on('click', '.btn-toggle-row-pass', function () {
        const tr = $(this).closest('tr');
        const acc = state.accounts.find(a => a.id === tr.data('id'));
        const span = tr.find('.pass-mask');
        const isVisible = span.data('visible');

        if (isVisible) {
            span.text('••••••••••••').data('visible', false);
            $(this).find('i').removeClass('fa-eye-slash').addClass('fa-eye');
        } else {
            span.text(acc.password).data('visible', true);
            $(this).find('i').removeClass('fa-eye').addClass('fa-eye-slash');
        }
    });

    $(document).on('click', '.btn-copy-user', function () {
        const id = $(this).closest('tr').data('id');
        const acc = state.accounts.find(a => a.id === id);
        navigator.clipboard.writeText(acc.username);
        showToast('Đã copy Username!', 'success');
    });

    $(document).on('click', '.btn-copy-pass', function () {
        const id = $(this).closest('tr').data('id');
        const acc = state.accounts.find(a => a.id === id);
        navigator.clipboard.writeText(acc.password);
        showToast('Đã copy Password! (Tự xóa khỏi bộ nhớ tạm sau 30s)', 'success');

        setTimeout(() => {
            navigator.clipboard.writeText('');
        }, 30000);
    });

    $('#gen-length').on('input', function () {
        $('#len-val').text($(this).val());
    });

    $('#btn-generate-pass').click(function () {
        const len = parseInt($('#gen-length').val());
        let charset = 'abcdefghijklmnopqrstuvwxyz';
        if ($('#gen-upper').is(':checked')) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        if ($('#gen-num').is(':checked')) charset += '0123456789';
        if ($('#gen-sym').is(':checked')) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

        const randomValues = new Uint32Array(len);
        window.crypto.getRandomValues(randomValues);
        let password = '';
        for (let i = 0; i < len; i++) {
            password += charset[randomValues[i] % charset.length];
        }
        $('#acc-password').val(password).attr('type', 'text');
    });

    $('.close-modal').click(function () {
        $(this).closest('.modal').addClass('hidden');
    });
});