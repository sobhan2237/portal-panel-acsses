// تأیید قبل از ارسال فرم‌های حساس
document.querySelectorAll("form[data-confirm]").forEach(function (f) {
  f.addEventListener("submit", function (e) {
    if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
  });
});

// سطح‌های مجاز بر اساس منبع انتخاب‌شده (فرم ثبت تیکت)
var resSel = document.getElementById("resource_id");
var lvlSel = document.getElementById("level_id");
if (resSel && lvlSel) {
  var fill = function () {
    var opt = resSel.options[resSel.selectedIndex];
    var levels = [];
    try { levels = JSON.parse(opt.getAttribute("data-levels") || "[]"); } catch (e) { levels = []; }
    var keep = lvlSel.getAttribute("data-selected");
    lvlSel.innerHTML = "";
    levels.forEach(function (l) {
      var o = document.createElement("option");
      o.value = l.id; o.textContent = l.name;
      if (String(l.id) === keep) o.selected = true;
      lvlSel.appendChild(o);
    });
  };
  resSel.addEventListener("change", function () { lvlSel.removeAttribute("data-selected"); fill(); });
  fill();
}

// کپی مقدار
document.querySelectorAll("[data-copy]").forEach(function (b) {
  b.addEventListener("click", function () {
    var v = document.getElementById(b.getAttribute("data-copy")).textContent.trim();
    if (navigator.clipboard) navigator.clipboard.writeText(v);
    b.textContent = "کپی شد";
  });
});

// بارگذاری فایل CSV داخل کادر متن
var csvFile = document.getElementById("csvfile");
var csvText = document.getElementById("csvtext");
if (csvFile && csvText) {
  csvFile.addEventListener("change", function () {
    var f = csvFile.files[0];
    if (!f) return;
    var rd = new FileReader();
    rd.onload = function () { csvText.value = rd.result; };
    rd.readAsText(f, "utf-8");
  });
}

// نمایش/پنهان‌کردن رمز در فرم‌های ورود و تغییر رمز
document.querySelectorAll("input[data-showpw]").forEach(function (cb) {
  cb.addEventListener("change", function () {
    var form = cb.closest("form");
    if (!form) return;
    form.querySelectorAll("input[data-pw], input[type=password], input[type=text][data-pw]").forEach(function (i) {
      i.setAttribute("data-pw", "1");
      i.type = cb.checked ? "text" : "password";
    });
  });
});
