#load "Model.fsx"

open System
open System.Globalization
open System.IO
open System.IO.Compression
open System.Xml.Linq
open Model

type Cell =
    | Text of string
    | Input of decimal
    | Fixed of decimal
    | NumberFormula of string * decimal
    | LabelFormula of string * string

type Row = { Style: int; Cells: Cell list }
type Sheet = { Name: string; Widths: float list; Rows: Row list }

let title value = { Style = 1; Cells = [ Text value ] }
let note value = { Style = 0; Cells = [ Text value ] }
let header values = { Style = 2; Cells = List.map Text values }
let row values = { Style = 0; Cells = values }
let blank = row []
let formula code cached = NumberFormula(code, cached)
let label code cached = LabelFormula(code, cached)
let alt index = sprintf "A%d" (index + 1)
let cols = ["B";"C";"D";"E";"F";"G";"H";"I";"J";"K"]
let pos i = [i/3; 2+i/3; 4+i%3; 7+i%3]
let codes = names |> List.map (fun x -> if x="Author" then "Автор" else x)
let col n = string (char (65+n))
let widths first n w = first :: List.replicate n w
let sheet name size content = {Name=name;Widths=size;Rows=content}
let altRow i cells = row (Text (alt i)::cells)
let formatSource = if primary then "Данные из файла опроса. Проверьте происхождение и коды участников." else "G1–G3 — мнения групп из исследования. Автор — индивидуальная анкета."
let overview =
    sheet "Итоги" [29.;17.;16.;17.;16.;16.;16.]
        [yield title "OpenSOC   /   Обнаружение вторжений"
         yield note formatSource
         yield header ["Комплекс";"Базовый";"При риске";"Сэвидж ↓";"Идеал ↓";"Нечёткая";"Правила"]
         for i in ids do
             let r = i+4
             yield row [Text (alt i+"   "+alternatives[i]);formula $"'Выбор'!B{r}" baseValues[i]
                        formula $"'Выбор'!E{r}" risk[i].[1];formula $"'Выбор'!I{r}" decisions[i].[2]
                        formula $"'Гарантии'!J{r}" distances[i];formula $"'Вывод'!I{r}" fuzzy[i].[0]
                        formula $"'Вывод'!M{r}" fuzzy[i].[4]]
         yield blank
         yield header ["Расчёт";"Назначение"]
         for name,desc in ["Анкеты","10 оценок на источник. Входы выделены синим, баллы от 1 до 9."
                           "Нагрузка","Число записей, размеры, классы и замена агентов. Данные проектные."
                           "Оценки","Нормирование, веса, взвешивание источников и развёртывание с нуля."
                           "Ранги","Индивидуальные оценки, связанные ранги, Кендалл и Спирмен."
                           "Пары","Предпочтения вычислены по оценкам, 15 пар."
                           "Выбор","Три режима, ожидание, вероятность успеха и критерии неопределённости."
                           "Гарантии","Абсолютная уступка, расстояние до идеала и Парето."
                           "Вывод","Функции принадлежности и правила."
                           "Устойчивость","Смена приоритетов и исключение каждого источника."] do
             yield row [Text name;Text desc]
         yield blank
         yield note "Вниз направлены только столбцы со знаком ↓. В остальных столбцах лучше большее значение."
         yield note "Публикация G1–G4 · Abdel-Basset et al. (2022), табл. 1, 10, 11 · doi.org/10.3390/s22114123 · CC BY 4.0, адаптация." ]

let ballots =
    let avg = meanRows responses
    let close = [for x in responses -> 1m - List.average (List.map2 (fun a b -> abs(a-b)) x avg)/8m]
    sheet "Анкеты" (widths 22. 12 13.)
        [yield title "01   /   Оценки компонентов"
         yield note formatSource
         yield header (["Источник";"K1 Wazuh";"K1 OSSEC";"K2 Wazuh";"K2 OSSEC";"K3 Suricata";"K3 Zeek";"K3 Snort";"K4 Suricata";"K4 Zeek";"K4 Snort";"Близость";"Вес c"])
         for e in experts do
             let r = e+4
             let diff = cols |> List.map (fun c -> $"ABS({c}{r}-{c}8)") |> String.concat "+"
             yield row ([Text codes[e]] @ List.map Input responses[e] @
                        [formula $"1-({diff})/80" close[e];formula $"L{r}/SUM(L4:L7)" competence[e]])
         yield row (Text "Среднее" :: List.map2 (fun c x -> formula $"AVERAGE({c}4:{c}7)" x) cols avg)
         yield row (Text "С учётом c" :: List.map2 (fun c x -> formula $"SUMPRODUCT({c}4:{c}7,M4:M7)" (dot x competence)) cols (List.transpose responses))
         yield blank
         yield row [Text "Проверка баллов";label "IF(AND(COUNT(B4:K7)=40,MIN(B4:K7)>=1,MAX(B4:K7)<=9,SUMPRODUCT(MOD(B4:K7,1))=0),\"OK\",\"Проверьте баллы\")" "OK"]
         yield note "K1 — системные журналы, K2 — журналы приложений, K3 — пакеты, K4 — полезность тревог."
         yield note "При изменении набора участников перенесите все четыре анкеты целиком. Групповые и индивидуальные ответы имеют разное происхождение." ]

let loadSheet =
    sheet "Нагрузка" (widths 23. 9 14.)
        [yield title "02   /   Поток событий до индексации"
         yield note "Один МБ равен 1 000 000 байт. Каждый столбец A1–A6 задаёт включение класса в расчёт."
         yield header (["Класс";"Записей";"Байт";"МБ/сут"] @ List.map alt ids)
         for j,(name,n,l) in List.indexed streams do
             let r = j+4
             yield row ([Text name;Input n;Input l;formula $"B{r}*C{r}/1000000" megabytes[j]] @ [for i in ids -> Input (mask i).[j]])
         yield blank
         yield row [Text "Бюджет, МБ/сут";Input budget]
         yield row [Text "Размер парка";Input hosts]
         yield header ["Вариант";"Классы";"МБ/сут";"Замены";"K5";"K6";"K7"]
         for i in ids do
             let c,r = col (4+i),14+i
             let q = quantities i
             yield altRow i [formula $"SUM({c}4:{c}9)" (raw i).[0];formula $"SUMPRODUCT(D4:D9,{c}4:{c}9)" (raw i).[1]
                             Input (raw i).[2];formula $"B{r}/6" q[0];formula $"MAX(0,1-C{r}/B11)" q[1];formula $"1-D{r}/B12" q[2]]
         yield note "Числа событий заданы на весь сегмент. При изменении парка укажите новые объёмы и число замен." ]

let expertTerm i r =
    pos i |> List.mapi (fun j k ->
        let c,w = cols[k],cols[j]
        $"('Анкеты'!{c}{r}-1)*'Оценки'!{w}12") |> String.concat "+"
let scoreSheet =
    sheet "Оценки" (widths 22. 10 14.)
        [yield title "03   /   Приведение к шкале от нуля до единицы"
         yield note "U(c) учитывает близость к среднему. U(0) исключает затраты на переход."
         yield header (["Вариант"] @ criteria @ ["U(c)";"U(0)";"Эксперты"])
         for i in ids do
             let r = i+4
             yield altRow i
                 ([for j,k in List.indexed (pos i) -> formula $"('Анкеты'!{cols[k]}8-1)/8" scores[i].[j]] @
                  [for j in 0..2 -> formula $"'Нагрузка'!{col (4+j)}{14+i}" scores[i].[4+j]] @
                  [formula $"({expertTerm i 9})/(8*SUM(B12:E12))*SUM(B13:E13)+SUMPRODUCT(F{r}:H{r},F13:H13)" adjusted[i]
                   formula $"SUMPRODUCT(B{r}:G{r},B13:G13)/SUM(B13:G13)" greenfield[i]
                   formula $"SUMPRODUCT(B{r}:E{r},B12:E12)/SUM(B12:E12)" (meanRows individual).[i]])
         yield blank
         yield header (["Режим"] @ criteria @ ["Сумма"])
         yield row (Text "Отношения" :: List.map Input priorities)
         for s in 0..2 do
             let r = s+13
             yield row ([Text $"S{s+1}"] @
                        [for j in 0..6 ->
                            if s=0 && j<4 then formula $"(1-SUM(F13:H13))*{cols[j]}12/SUM(B12:E12)" weights[s].[j]
                            else Input weights[s].[j]] @ [formula $"SUM(B{r}:H{r})" 1m])
         yield blank
         yield header ["Параметр";"S1";"S2";"S3";"Сумма"]
         yield row ([Text "Вероятности"] @ List.map Input probabilities @ [formula "SUM(B18:D18)" 1m])
         yield row [Text "Порог";Input threshold]
         yield row [Text "Вес худшего";Input pessimism]
         yield row [Text "Уступка";Input concession]
         yield note "Суммы весов по строкам 13–15 и вероятностей в строке 18 должны равняться единице." ]

let rankSheet =
    let opt code = function Some x -> formula code x | None -> label code "н/д"
    sheet "Ранги" (widths 21. 10 13.)
        [yield title "04   /   Экспертный блок и согласованность"
         yield note "Столбцы B–E содержат полезности, F–I содержат средние ранги. Нулевую дисперсию отмечаем как н/д."
         yield header (["Вариант"] @ codes @ (List.map (fun x -> "Р. "+x) codes) @ ["Сумма";"Очки"])
         for i in ids do
             let r = i+4
             yield altRow i
                 ([for e in experts -> formula $"({expertTerm i (e+4)})/(8*SUM('Оценки'!B12:E12))" individual[e].[i]] @
                  [for e in experts do
                     let c = cols[e]
                     yield formula $"RANK({c}{r},{c}4:{c}9,0)+(COUNTIF({c}4:{c}9,{c}{r})-1)/2" ranks[e].[i]] @
                  [formula $"SUM(F{r}:I{r})" sums[i];formula $"SUMIF('Пары'!A4:A18,A{r},'Пары'!H4:H18)+SUMIF('Пары'!B4:B18,A{r},'Пары'!I4:I18)" points[i]])
         yield row ([Text "Поправка T";Text ""; Text ""; Text ""; Text ""] @
                    [for e in experts do
                        let c = col (5+e)
                        let terms = [for r in 4..9 -> $"COUNTIF({c}4:{c}9,{c}{r})^2-1"] |> String.concat "+"
                        yield formula terms (ties ranks[e])])
         yield row [Text "Кендалл W";opt "IFERROR(12*DEVSQ(J4:J9)/(16*210-4*SUM(F10:I10)),\"н/д\")" kendall]
         yield blank
         yield header (["Спирмен"] @ codes)
         for e in experts do
             let c = col (5+e)
             yield row (Text codes[e] :: [for f in experts do
                                            let d = col (5+f)
                                            yield opt $"IFERROR(CORREL({c}4:{c}9,{d}4:{d}9),\"н/д\")" (spearman e f)]) ]

let pairSheet =
    sheet "Пары" (widths 16. 8 15.)
        [yield title "05   /   Попарные предпочтения"
         yield note "Плюс один означает преимущество первой альтернативы. Ноль означает равенство."
         yield header (["Первая";"Вторая"] @ codes @ ["Баланс";"Первой";"Второй"])
         for k,(i,j) in List.indexed pairsAlt do
             let r,b = k+4,List.sum votes[k]
             let first = (1m+decimal(sign b))/2m
             yield row ([Text(alt i);Text(alt j)] @
                        [for e in experts do
                           let c = cols[e]
                           yield formula $"SIGN('Ранги'!{c}{i+4}-'Ранги'!{c}{j+4})" votes[k].[e]] @
                        [formula $"SUM(C{r}:F{r})" b;formula $"(1+SIGN(G{r}))/2" first;formula $"1-H{r}" (1m-first)]) ]
let choiceSheet =
    sheet "Выбор" (widths 18. 9 14.)
        [yield title "06   /   Полезность по режимам и решение при риске"
         yield note "В третьем режиме приоритет отдан экономии места. Для Сэвиджа ищем минимум."
         yield header ["Вариант";"S1";"S2";"S3";"Ожидание";"P порога";"Вальд";"Лаплас";"Сэвидж ↓";"Гурвиц"]
         for i in ids do
             let r = i+4
             let prob = [for c in ["B";"C";"D"] -> $"IF({c}{r}>='Оценки'!B19,'Оценки'!{c}18,0)"] |> String.concat "+"
             yield altRow i
                 ([for s in 0..2 -> formula $"SUMPRODUCT('Оценки'!B{r}:H{r},'Оценки'!B{s+13}:H{s+13})" payoffs[i].[s]] @
                  [formula $"SUMPRODUCT(B{r}:D{r},'Оценки'!B18:D18)" risk[i].[1];formula prob risk[i].[2]
                   formula $"MIN(B{r}:D{r})" decisions[i].[0];formula $"AVERAGE(B{r}:D{r})" decisions[i].[1]
                   formula $"MAX(B{r+8}:D{r+8})" decisions[i].[2]
                   formula $"'Оценки'!B20*G{r}+(1-'Оценки'!B20)*MAX(B{r}:D{r})" decisions[i].[3]])
         yield blank
         yield header ["Сожаление";"S1";"S2";"S3"]
         for i in ids do
             yield altRow i [for s in 0..2 do
                               let c = cols[s]
                               yield formula $"MAX({c}4:{c}9)-{c}{i+4}" regrets[i].[s]] ]

let robust =
    sheet "Гарантии" (widths 18. 11 13.)
        [yield title "07   /   Уступка по качеству и расстояние Чебышёва"
         yield note "Q — анализ и охват. R — резерв и миграция. Среди допущенных вариантов сравнивайте минимум R."
         yield header ["Вариант";"Q1";"Q2";"Q3";"R1";"R2";"R3";"Мин. Q";"Мин. R";"Идеал ↓";"Допуск";"Парето"]
         for i in ids do
             let r = i+4
             let addr a b n = $"'Оценки'!{a}{n}:{b}{n}"
             let distancesExpr =
                 [for s in 13..15 do
                    for c in cols[..6] -> $"(MAX('Оценки'!{c}4:{c}9)-'Оценки'!{c}{r})*'Оценки'!{c}{s}"] |> String.concat ","
             let dominatesExpr t =
                 let test op = cols[..6] |> List.map (fun c -> $"'Оценки'!{c}{t}{op}'Оценки'!{c}{r}") |> String.concat ","
                 sprintf "AND(%s,OR(%s))" (test ">=") (test ">")
             let others = [for t in 4..9 do if t<>r then yield dominatesExpr t] |> String.concat ","
             let yn = function true -> "Да" | false -> "Нет"
             yield altRow i
                 ([for g,a,b in [0,"B","F";1,"G","H"] do
                     for s in 0..2 do
                        let wr = addr a b (13+s)
                        yield formula $"SUMPRODUCT({addr a b r},{wr})/SUM({wr})" (groupValue i blocks[g] weights[s])] @
                  [formula $"MIN(B{r}:D{r})" quality[i];formula $"MIN(E{r}:G{r})" cost[i]
                   formula $"MAX({distancesExpr})" distances[i];label $"IF(H{r}>=B11,\"Да\",\"Нет\")" (yn (quality[i]>=cutoff))
                   label $"IF(OR({others}),\"Нет\",\"Да\")" (yn (List.contains i pareto))])
         yield blank
         yield row [Text "Порог Q";formula "MAX(H4:H9)-'Оценки'!B21" cutoff] ]

let fuzzySheet =
    sheet "Вывод" (widths 16. 12 13.)
        [yield title "08   /   Нечёткие оценки"
         yield note "Единая шкала достаточности от 0,25 до 0,80. Внутри каждой группы действует минимум."
         yield header (["Вариант"] @ criteria @ ["Сумма";"Высокая";"Средняя";"Низкая";"Вывод"])
         for i in ids do
             let r = i+4
             let q,h = $"MIN(B{r}:F{r})",$"MIN(G{r}:H{r})"
             yield altRow i
                 ([for j,c in List.indexed cols[..6] -> formula $"MIN(1,MAX(0,('Оценки'!{c}{r}-0.25)/0.55))" members[i].[j]] @
                  [formula $"SUMPRODUCT(B{r}:H{r},'Оценки'!B13:H13)" fuzzy[i].[0]
                   formula $"MIN({q},{h})" fuzzy[i].[1]
                   formula $"MAX(MIN({q},1-{h}),MIN(1-{q},{h}))" fuzzy[i].[2]
                   formula $"MIN(1-{q},1-{h})" fuzzy[i].[3]
                   formula $"(J{r}+0.5*K{r})/SUM(J{r}:L{r})" fuzzy[i].[4]]) ]

let sensitivity =
    sheet "Устойчивость" (widths 23. 6 14.)
        [yield title "09   /   Смена приоритетов"
         yield note "Разности даны для A1 и конкурента. Доля от нуля до единицы задаёт точку равенства."
         yield header ["Переход";"Начало";"Конец";"Доля"]
         for s,j in [1,1;2,2] do
             let r = 3+s
             let a,b = baseValues[0]-baseValues[j],scenarios[s].[0]-scenarios[s].[j]
             let c = cols[s]
             let code = $"IF(OR(B{r}=C{r},B{r}*C{r}>0),\"нет\",B{r}/(B{r}-C{r}))"
             yield row [Text $"S1 → S{s+1}, A1–A{j+1}";formula $"'Выбор'!B4-'Выбор'!B{j+4}" a
                        formula $"'Выбор'!{c}4-'Выбор'!{c}{j+4}" b
                        if a=b || a*b>0m then label code "нет" else formula code (a/(a-b))]
         yield blank
         yield header (["Без источника"] @ List.map alt ids)
         for e in experts do
             let v = leaveOut e
             yield row (Text codes[e] :: [for i in ids do
                                             let r,c = i+4,cols[e]
                                             yield formula $"(4*'Выбор'!B{r}-'Ранги'!{c}{r}*SUM('Оценки'!B13:E13)-SUMPRODUCT('Оценки'!F{r}:H{r},'Оценки'!F13:H13))/3" v[i]])
         yield blank
         yield note "Контрольный расчёт по публикации и исходной анкете автора. Значения из отчёта для сравнения, фиксированы."
         yield header (["Состав"] @ List.map alt ids)
         for name,values in List.zip ["Без G1";"Без G2";"Без G3";"Без G4";"Только G1–G4"] (comparePanels @ [publishedOnly]) do
             yield row (Text name :: (values |> List.map Fixed)) ]

let mainNs = XNamespace.Get "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
let relNs = XNamespace.Get "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
let packageRelNs = XNamespace.Get "http://schemas.openxmlformats.org/package/2006/relationships"
let typesNs = XNamespace.Get "http://schemas.openxmlformats.org/package/2006/content-types"

let attribute name value = XAttribute(XName.Get name, value)
let element (ns: XNamespace) name (content: obj list) = XElement(ns + name, content |> List.toArray)
let main name content = element mainNs name content
let invariant (value: decimal) = value.ToString(CultureInfo.InvariantCulture)

let renderCell rowIndex columnIndex style cell =
    let coordinate = sprintf "%c%d" (char (int 'A' + columnIndex)) rowIndex
    let common = [ attribute "r" coordinate :> obj ]
    let styled id = common @ [ attribute "s" id :> obj ]
    match cell with
    | Text value ->
        main "c" (styled style @
            [ attribute "t" "inlineStr"
              main "is" [ main "t" [ value ] ] ])
    | Fixed value -> main "c" (styled 4 @ [ main "v" [ invariant value ] ])
    | Input value -> main "c" (styled 3 @ [ main "v" [ invariant value ] ])
    | NumberFormula (code, cached) ->
        main "c" (styled 4 @ [ main "f" [ code ]; main "v" [ invariant cached ] ])
    | LabelFormula (code, cached) ->
        main "c" (styled 4 @ [ attribute "t" "str"; main "f" [ code ]; main "v" [ cached ] ])

let worksheet sheet =
    let cols =
        sheet.Widths |> List.mapi (fun i width ->
            main "col" [ attribute "min" (i+1); attribute "max" (i+1); attribute "width" width; attribute "customWidth" 1 ] :> obj)

    let rows =
        sheet.Rows |> List.mapi (fun i contents ->
            let style =
                match contents.Style with
                | 1 -> [ attribute "ht" 28 :> obj; attribute "customHeight" 1 ]
                | 2 -> [ attribute "ht" 23 :> obj; attribute "customHeight" 1 ]
                | _ -> []
            let cells = contents.Cells |> List.mapi (fun j cell -> renderCell (i+1) j contents.Style cell :> obj)
            main "row" ([ attribute "r" (i+1) :> obj ] @ style @ cells) :> obj)

    main "worksheet"
        [ main "sheetViews"
            [ main "sheetView"
                [ attribute "workbookViewId" 0
                  main "pane"
                    [ attribute "ySplit" 3; attribute "topLeftCell" "A4"
                      attribute "activePane" "bottomLeft"; attribute "state" "frozen" ] ] ]
          main "cols" cols
          main "sheetData" rows ]

let styles = XElement.Parse """
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="1"><numFmt numFmtId="164" formatCode="0.0000"/></numFmts>
  <fonts count="4">
    <font><sz val="11"/><color rgb="FF183348"/><name val="Calibri"/></font>
    <font><b/><sz val="16"/><color rgb="FF183348"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><sz val="11"/><color rgb="FF174C82"/><name val="Calibri"/></font>
  </fonts>
  <fills count="5">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF183348"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFDDEEFF"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF0F7F6"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="5">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>
    <xf numFmtId="0" fontId="2" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center"/></xf>
    <xf numFmtId="0" fontId="3" fillId="3" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="164" fontId="0" fillId="4" borderId="0" xfId="0" applyFill="1" applyNumberFormat="1"/>
  </cellXfs>
  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>"""

let writeWorkbook file sheets =
    let outputPath = Path.GetFullPath file
    let tempPath = Path.Combine(Path.GetDirectoryName outputPath, Guid.NewGuid().ToString("N") + ".xlsx")
    let sheetIds = sheets |> List.mapi (fun i sheet -> sprintf "rId%d" (i+1), sheet)
    let sheetPath i = sprintf "worksheets/sheet%d.xml" (i+1)
    let relationship id relationType target =
        element packageRelNs "Relationship"
            [ attribute "Id" id; attribute "Type" (relNs.NamespaceName + "/" + relationType)
              attribute "Target" target ] :> obj
    let overrideType part suffix =
        element typesNs "Override"
            [ attribute "PartName" part
              attribute "ContentType" ("application/vnd.openxmlformats-officedocument.spreadsheetml." + suffix) ] :> obj

    try
        do
            use archive = ZipFile.Open(tempPath, ZipArchiveMode.Create)
            let write path (value: XElement) =
                use stream = archive.CreateEntry(path).Open()
                value.Save stream

            write "[Content_Types].xml"
                (element typesNs "Types"
                    [ yield element typesNs "Default"
                          [ attribute "Extension" "rels"
                            attribute "ContentType" "application/vnd.openxmlformats-package.relationships+xml" ]
                      yield element typesNs "Default" [ attribute "Extension" "xml"; attribute "ContentType" "application/xml" ]
                      yield overrideType "/xl/workbook.xml" "sheet.main+xml"
                      yield overrideType "/xl/styles.xml" "styles+xml"
                      for i in 0 .. sheets.Length-1 do
                          yield overrideType ("/xl/" + sheetPath i) "worksheet+xml" ])
            write "_rels/.rels" (element packageRelNs "Relationships" [ relationship "rId1" "officeDocument" "xl/workbook.xml" ])
            write "xl/_rels/workbook.xml.rels"
                (element packageRelNs "Relationships"
                    [ for i, (id, _) in List.indexed sheetIds do
                          yield relationship id "worksheet" (sheetPath i)
                      yield relationship "rIdStyles" "styles" "styles.xml" ])
            write "xl/workbook.xml"
                (main "workbook"
                    [ main "sheets"
                        [ for i, (id, sheet) in List.indexed sheetIds do
                              yield main "sheet"
                                  [ attribute "name" sheet.Name; attribute "sheetId" (i+1); XAttribute(relNs + "id", id) ] ]
                      main "calcPr" [ attribute "calcMode" "auto"; attribute "fullCalcOnLoad" 1 ] ])
            write "xl/styles.xml" styles
            for i, sheet in List.indexed sheets do
                write ("xl/" + sheetPath i) (worksheet sheet)

        File.Move(tempPath, outputPath, true)
    finally
        if File.Exists tempPath then File.Delete tempPath

let targetPath =
    fsi.CommandLineArgs
    |> Array.tryItem 1
    |> Option.defaultValue (Path.Combine(__SOURCE_DIRECTORY__, "Расчёты.xlsx"))

writeWorkbook targetPath [ overview; ballots; loadSheet; scoreSheet; rankSheet; pairSheet; choiceSheet; robust; fuzzySheet; sensitivity ]
printfn "Книга Excel сохранена в %s" targetPath
