// 1) 목차 만들기
function buildToc() {
  const headings = document.querySelectorAll(".article .wiki-heading");
  const list = document.getElementById("toc-list");
  const counter = [0, 0]; // [h2 번호, h3 번호]

  headings.forEach((h, i) => {
    const title = h.textContent; // 번호를 붙이기 전에 제목 글자만 저장
    let num;

    if (h.tagName === "H2") {
      counter[0] += 1;
      counter[1] = 0; // 새 h2가 나오면 h3 번호를 처음부터 다시 셈
      num = `${counter[0]}.`;
    } else {
      counter[1] += 1;
      num = `${counter[0]}.${counter[1]}.`;
    }

    const id = `s-${i + 1}`;
    h.id = id;
    h.insertAdjacentHTML("afterbegin", `<a class="num" href="#toc">${num}</a>`);

    const li = document.createElement("li");
    if (h.tagName === "H3") li.className = "sub";
    li.innerHTML = `<a href="#${id}">${num}</a> ${title}`;
    list.appendChild(li);
  });
}

// 2) 문단 접기
function bindFolding() {
  document.querySelectorAll(".wiki-heading").forEach((h) => {
    h.addEventListener("click", (e) => {
      if (e.target.classList.contains("num")) return; // 번호를 누르면 목차로 이동만 하고 접지 않음
      h.nextElementSibling.classList.toggle("hidden");
    });
  });
}

// 3) 각주 만들기
function buildFootnotes() {
  const notes = document.querySelectorAll(".fn");
  const list = document.querySelector("#footnotes ol");

  notes.forEach((sup, i) => {
    const n = i + 1;
    sup.textContent = `[${n}]`;
    sup.id = `rfn-${n}`;

    const li = document.createElement("li");
    li.id = `fn-${n}`;
    li.innerHTML = `<a href="#rfn-${n}">[${n}]</a> ${sup.dataset.note}`;
    list.appendChild(li);

    sup.addEventListener("click", () => { location.hash = `fn-${n}`; });
  });
}

// 시작점
document.addEventListener("DOMContentLoaded", () => {
  buildToc();
  bindFolding();
  buildFootnotes();
});
