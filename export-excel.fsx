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
    | Scalar of decimal
    | IntegerFormula of string * decimal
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
let codes = names
let col n = string (char (65+n))
let widths first n w = first :: List.replicate n w
let sheet name size content = {Name=name;Widths=size;Rows=content}
let altRow i cells = row (Text (alt i)::cells)
let formatSource =
    if primary then "Отдельные анкеты E1–E4 из указанного файла."
    else "Четыре группы из таблицы 11 статьи Abdel-Basset et al. (2022). Собственный опрос не проводился."
let overview =
    sheet "Итоги" [29.;17.;16.;17.;16.;16.;16.]
        [yield title "OpenSOC   /   Обнаружение вторжений"
         yield note formatSource
         yield header ["Комплекс";"Базовый";"При риске";"Сэвидж ↓";"Идеал ↓";"Нечёткая";"Правила"]
         for i in ids do
             let r = i+4
             yield row [Text (alt i+"   "+alternatives[i]);formula $"'Выбор'!B{r}" baseValues[i]
                        formula $"'Риск'!B{r}" risk[i].[0];formula $"'Риск'!J{r}" decisions[i].[1]
                        formula $"'Выбор'!E{r}" metrics[i].[0];formula $"'Вывод'!K{r}" (List.average triangles[i])
                        formula $"'Вывод'!G{r}" fuzzy[i].[5]]
         yield blank
         yield header ("Состав групп" :: List.map alt ids)
         yield row (Text "Все группы" :: [for i in ids -> formula $"B{4+i}" baseValues[i]])
         for e in experts do
             let v = leaveOut e
             yield row (Text ("Без "+codes[e]) :: [for i in ids -> formula $"'Устойчивость'!{cols[i]}{8+e}" v[i]])
         yield row (Text "Все группы без K4" :: [for i in ids -> formula $"'Оценки'!K{4+i}" noAlerts[i]])
         yield row (Text "Все группы без K7" :: [for i in ids -> formula $"'Оценки'!J{4+i}" greenfield[i]])
         yield note "В каждой строке выбирают максимум. K4 — работа с тревогами, K7 — замена агентов. Равные максимумы означают ничью."
         yield note "При исключении группы заново рассчитываются ранги, коэффициенты компетентности и веса критериев."
         yield blank
         yield note "В столбцах со стрелкой вниз предпочтительны меньшие значения. Остальные показатели максимизируются."
         yield note "Приоритеты ЛПР заданы на листе «Оценки». Состояния среды определяются сетевой нагрузкой на листе «Поток»."
         yield note "Перебор порядков и тесты перестановок рассчитаны в F#. Для новых исходных данных повторно создайте книгу."
         yield note "Источник исходной шкалы и весов · doi.org/10.3390/s22114123 · таблицы 1, 10 и 11 · CC BY 4.0, адаптация." ]

let ballots =
    let avg = meanRows responses
    sheet "Анкеты" (widths 22. 10 14.)
        [yield title "01   /   Оценки компонентов"
         yield note formatSource
         yield header ["Источник";"K1 Wazuh";"K1 OSSEC";"K2 Wazuh";"K2 OSSEC";"K3 Suricata";"K3 Zeek";"K3 Snort";"K4 Suricata";"K4 Zeek";"K4 Snort"]
         for e in experts do yield row (Text codes[e] :: List.map Input responses[e])
         yield row (Text "Среднее" :: List.map2 (fun c x -> formula $"AVERAGE({c}4:{c}7)" x) cols avg)
         yield blank
         yield row [Text "Проверка баллов";label "IF(AND(COUNT(B4:K7)=40,MIN(B4:K7)>=1,MAX(B4:K7)<=9,SUMPRODUCT(MOD(B4:K7,1))=0),\"OK\",\"Проверьте баллы\")" "OK"]
         yield note "K1 — системные журналы, K2 — журналы приложений, K3 — пакеты, K4 — работа с тревогами."
         if not primary then
             yield note "Соответствие признаков публикации K1 — HLC, K2 — ALC, K3 — NPC, K4 — ISC. Коды термов хранятся в provenance.csv." ]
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
// Общая разметка расчёта для основного и контрольных составов.
// В одном блоке 4 × 28 строк итераций и 12 строк нормирования.
let blockStart b = 4+124*b
let resultRow b = blockStart b+113
let limit = 20
let scoreSheet =
    sheet "Оценки" (widths 22. 10 14.)
        [yield title "03   /   Полное нормирование и веса критериев"
         yield note "При нулевом размахе и оценка, и вес записаны нулями. В записке на месте такой оценки стоит прочерк."
         yield header (["Вариант"] @ criteria @ ["По баллам";"Без K7";"Без K4"])
         for i in ids do
             let r = i+4
             let control = $"AVERAGE('Ранги'!B{r}:E{r})*SUM(B25:E25)+SUMPRODUCT('Нагрузка'!E{14+i}:G{14+i},F25:H25)"
             yield altRow i
                 ([for j in 0..6 -> formula $"'Веса'!{cols[j]}{resultRow 0+i}" scores[i].[j]] @
                  [formula control direct[i]
                   formula $"SUMPRODUCT(B{r}:G{r},B13:G13)/SUM(B13:G13)" greenfield[i]
                   formula $"('Выбор'!B{r}-E{r}*E13)/(1-E13)" noAlerts[i]])
         yield row ([Text "Размах"] @ [for j in 0..6 -> formula $"'Веса'!{cols[j]}{resultRow 0+6}" spans[j]])
         yield header (["Приоритет"] @ criteria @ ["Сумма"])
         yield row (Text "Отношения" :: List.map Input priorities)
         for s in 0..2 do
             let r = s+13
             yield row ([Text $"P{s+1}"] @
                        [for j in 0..6 do
                            let c = cols[j]
                            yield formula $"{c}{s+30}/SUM(B{s+30}:H{s+30})" weights[s].[j]] @ [formula $"SUM(B{r}:H{r})" 1m])
         yield blank
         yield header ["Параметр";"k = 1";"k = 2";"k = 3";"Сумма"]
         yield row ([Text "Вероятности"] @ List.map Input probabilities @ [formula "SUM(B18:D18)" 1m])
         yield row [Text "Порог";Input threshold]
         yield row [Text "Вес худшего";Input pessimism]
         yield row [Text "Доверие";Input trust]
         yield note "Строки 25–27 задают исходные веса. В строках 30–32 обнулены веса постоянных критериев. Строки 13–15 нормированы."
         yield blank
         yield header (["До исключения"] @ criteria @ ["Сумма"])
         for s in 0..2 do
             let r = s+25
             yield row ([Text $"P{s+1}"] @
                        [for j in 0..6 ->
                            if s=0 && j<4 then formula $"(1-SUM(F25:H25))*{cols[j]}12/SUM(B12:E12)" nominal[s].[j]
                            else Input nominal[s].[j]] @ [formula $"SUM(B{r}:H{r})" 1m])
         yield blank
         yield header ("После исключения"::criteria)
         for s in 0..2 do
             yield row ([Text $"P{s+1}"] @
                        [for j in 0..6 do
                            let c = cols[j]
                            yield formula $"IF({c}10=0,0,{c}{s+25})" (if spans[j]=0m then 0m else nominal[s].[j])]) ]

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

let rankAddress j e =
    let c = col (5+e)
    let r = 12+j*9
    $"'Согласие'!{c}{r}:{c}{r+5}"
let scenarioBlock block description sourceIds =
    let name e = codes[e]
    let panelNames = List.map name sourceIds
    let rr = criterionRanks (sourceIds |> List.map (fun e -> responses[e]))
    let group = groupRanks rr
    let x,w,ranges = prepare group
    let u = utility x w.Head
    let n = List.length sourceIds
    let indices = [0..n-1]
    let last = col n
    let first = blockStart block
    let res = resultRow block
    let vals = List.map2 (@) group (List.map raw ids)
    [for j in dimensions do
        let mat = rr[j]
        let history = solve mat
        if history.Length>limit+1 then failwith "Увеличьте число шагов на листе весов"
        let stepAt t = history[min t (history.Length-1)]
        let start = first+28*j
        let gram = [for a in mat -> [for b in mat -> dot a b]]
        yield header ($"{criteria[j]} · {description}" :: panelNames)
        for e in indices do
            let a = rankAddress j sourceIds[e]
            yield row (Text panelNames[e] :: [for f in indices -> formula $"SUMPRODUCT({a},{rankAddress j sourceIds[f]})" gram[e].[f]])
        if n=3 then yield blank
        yield header (["Шаг"] @ panelNames @ (if n=3 then [""] else []) @ ["Макс. сдвиг"] @ [for code in panelNames -> "h · "+code])
        yield row (Text "0"::List.map Fixed (stepAt 0))
        for t in 1..limit do
            let r = start+6+t
            let prev,current = stepAt (t-1),stepAt t
            let change = [for e in indices -> $"ABS({cols[e]}{r}-{cols[e]}{r-1})"] |> String.concat ","
            yield row ([Text (string t)] @
                       [for e in indices do
                           let frac = $"{col (6+e)}{r}/SUM(G{r}:{col (5+n)}{r})"
                           let code = if t=1 then frac else $"IF(F{r-1}<1E-8,{cols[e]}{r-1},{frac})"
                           yield formula code current[e]] @ (if n=3 then [Text ""] else []) @
                       [formula $"MAX({change})" (stepError current prev)] @
                       [for e in indices -> formula $"SUMPRODUCT(B{start+1+e}:{last}{start+1+e},B{r-1}:{last}{r-1})" (dot gram[e] prev)])
        let lastStep = start+6+limit
        yield row ([Text "Ранг группы"] @ [
          for i in ids do
            let expr =
                [for e in indices do
                    let c = col (5+sourceIds[e])
                    yield $"{cols[e]}{lastStep}*'Согласие'!{c}{12+9*j+i}"] |> String.concat "+"
            yield formula expr group[i].[j]] @ [formula $"SUM(B{lastStep+1}:G{lastStep+1})" 21m])
     yield header ([description] @ criteria @ ["U"] @ criteria @ ["Сумма рангов"])
     for i in ids do
        let r = res+i
        yield altRow i
             ([for j in 0..6 do
                 let c = col (9+j)
                 let z = if j=4 then $"{c}{r}-MIN({c}{res}:{c}{res+5})" else $"MAX({c}{res}:{c}{res+5})-{c}{r}"
                 yield formula $"IF({cols[j]}{res+6}=0,0,({z})/{cols[j]}{res+6})" x[i].[j]] @
              [formula $"SUMPRODUCT(B{r}:H{r},B{res+8}:H{res+8})" u[i]] @
              [for j in dimensions -> formula $"{cols[i]}{first+j*28+27}" group[i].[j]] @
              [for j in 0..2 -> formula $"'Нагрузка'!{cols[j]}{14+i}" vals[i].[4+j]] @
              [formula $"SUM(J{r}:M{r})" (List.sum group[i])])
     yield row (Text "Размах" :: [for j in 0..6 do
                                    let c = col (9+j)
                                    yield formula $"MAX({c}{res}:{c}{res+5})-MIN({c}{res}:{c}{res+5})" ranges[j]])
     yield row (Text "До нормировки" :: [for j in 0..6 do
                                            let c = cols[j]
                                            yield formula $"IF({c}{res+6}=0,0,'Оценки'!{c}25)" (if ranges[j]=0m then 0m else nominalBase[j])])
     yield row (Text "Вес P1" :: [for j in 0..6 -> formula $"{cols[j]}{res+7}/SUM(B{res+7}:H{res+7})" w.Head[j]])
     yield note "B–H — полная нормировка, J–M — групповые ранги, N–P — охват, объём и число замен."
     yield blank]
let controls = [for e in experts -> "Без "+codes[e],List.removeAt e experts]
let iterationSheet mainPanel =
    let name,panels = if mainPanel then "Веса",[("Основной",experts)] else "Пересчёт",controls
    sheet name (widths 24. 16 15.)
        ([title "Евланов и Кутузов   /   Отдельные расчёты по K1–K4"
          note "Матрица скалярных произведений рангов, затем итерации. При сдвиге меньше 10^(-8) коэффициенты фиксируются."
          note "В строках групповых рангов B–G отвечают A1–A6, H содержит контрольную сумму 21. Результаты первого блока в строках 117–125."] @
         (panels |> List.mapi (fun b (label,src) -> scenarioBlock b label src) |> List.concat))

let agreementSheet =
    sheet "Согласие" (widths 18. 13 14.)
        [yield title "Расстояния между ранжировками и коэффициент Кендалла"
         yield note "B–E — суммы расстояний до всех четырёх ранжировок. Ниже приведены исходные оценки и средние ранги."
         yield header (["Показатель"] @ codes @ ["W";"S";"Сумма T";"ρ 1,2";"ρ 1,3";"ρ 1,4";"ρ 2,3";"ρ 2,4";"ρ 3,4"])
         for j,(sumsD,w) in List.indexed comparisons do
             let start = 12+j*9
             let distance c =
                 [for d in cols[..3] do
                     if d<>c then yield $"SUMPRODUCT(ABS({c}{59+18*j}:{c}{73+18*j}-{d}{59+18*j}:{d}{73+18*j}))"]
                 |> String.concat "+"
             let code = $"IFERROR(12*DEVSQ(J{start}:J{start+5})/(16*210-4*SUM(F{start+6}:I{start+6})),\"н/д\")"
             yield row ([Text (if j=4 then "B" else criteria[j])] @
                        [for e in experts -> formula (distance cols[e]) sumsD[e]] @
                        [match w with Some x -> formula code x | None -> label code "н/д"] @
                        (let rr = if j=4 then ranks else separate[j]
                         [yield formula $"DEVSQ(J{start}:J{start+5})" (List.transpose rr |> List.map List.sum |> centered |> List.sumBy (fun x -> x*x))
                          yield formula $"SUM(F{start+6}:I{start+6})" (List.sumBy ties rr)
                          for a,b in pairs experts do
                              let c,d = col (5+a),col (5+b)
                              let expr = $"IFERROR(CORREL({c}{start}:{c}{start+5},{d}{start}:{d}{start+5}),\"н/д\")"
                              yield match rho rr a b with Some x -> formula expr x | None -> label expr "н/д"]))
         yield blank
         yield blank
         let matrices = [for j in dimensions -> criterionMatrix responses j] @ [individual]
         for j,mat in List.indexed matrices do
             let start = 12+j*9
             let rr = List.map ranksOf mat
             yield header ([(if j=4 then "B" else criteria[j])] @ codes @ (List.map (fun x -> "Р. "+x) codes) @ ["Сумма"] )
             for i in ids do
                 let r = start+i
                 yield altRow i
                     ([for e in experts do
                         let src = if j=4 then $"'Ранги'!{cols[e]}{4+i}" else $"'Анкеты'!{cols[(pos i).[j]]}{4+e}"
                         yield formula src mat[e].[i]] @
                      [for e in experts do
                         let c = cols[e]
                         yield formula $"RANK({c}{r},{c}{start}:{c}{start+5},0)+(COUNTIF({c}{start}:{c}{start+5},{c}{r})-1)/2" rr[e].[i]] @
                      [formula $"SUM(F{r}:I{r})" (rr |> List.sumBy (fun a -> a[i]))])
             yield row ([Text "Связи";Text "";Text "";Text "";Text ""] @
                        [for e in experts do
                            let c = col (5+e)
                            let terms = [for r in start..start+5 -> $"COUNTIF({c}{start}:{c}{start+5},{c}{r})^2-1"] |> String.concat "+"
                            yield formula terms (ties rr[e])])
             yield blank
         for j,mat in List.indexed matrices do
             let start = 12+j*9
             let signs = preferences mat
             yield blank
             yield blank
             yield header ((if j=4 then "B" else criteria[j])::codes)
             for k,(a,b) in List.indexed pairsAlt do
                 yield row (Text (alt a+" / "+alt b) :: [for e in experts do
                                                             let c = cols[e]
                                                             yield formula $"SIGN({c}{start+a}-{c}{start+b})" signs[k].[e]]) ]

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
    sheet "Выбор" (widths 22. 8 16.)
        [yield title "Определённость · приоритеты, расстояния и компромиссы"
         yield note "Режимы приоритетов P1–P3 при одной и той же нагрузке. Все расстояния даны в квадрате."
         yield header ["Вариант";"Базовый";"Охват";"Резерв";"Идеал ↓";"Антиидеал";"Размах";"Произведение";"Парето"]
         for i in ids do
             let r = 4+i
             let terms f sep = [for c in cols[..6] -> f $"'Оценки'!{c}13" $"'Оценки'!{c}{r}"] |> String.concat sep
             let spread = terms (fun w x -> $"IF({w}>0,{w}*{x},2)") ","
             let condition = [for k in ids do
                                 if i<>k then yield $"AND(SUMPRODUCT(--('Оценки'!B{k+4}:H{k+4}<'Оценки'!B{r}:H{r}))=0,SUM('Оценки'!B{k+4}:H{k+4})>SUM('Оценки'!B{r}:H{r}))"] |> String.concat ","
             yield altRow i
                 ([for s in 0..2 -> formula $"SUMPRODUCT('Оценки'!B{r}:H{r},'Оценки'!B{13+s}:H{13+s})" scenarios[s].[i]] @
                  [formula (terms (fun w x -> $"({w}*(1-{x}))^2") "+") metrics[i].[0]
                   formula (terms (fun w x -> $"({w}*{x})^2") "+") metrics[i].[1]
                   formula ("MAX("+terms (fun w x -> $"{w}*{x}") ","+")-MIN("+spread+")") metrics[i].[2]
                   formula (terms (fun w x -> $"IF({w}>0,{x}^{w},1)") "*") metrics[i].[3]
                   formula $"IF(OR({condition}),0,1)" (if List.contains i pareto then 1m else 0m)]) ]
let trafficSheet =
    sheet "Поток" (widths 22. 12 13.)
        [yield title "Состояния среды · меняется только сеть"
         yield note "Сначала сохраняются оба узловых журнала. В пределах оставшегося бюджета сохраняется одинаковая доля сетевых классов."
         yield header ["Вариант";"V1";"V2";"V3";"f1";"f2";"f3";"u1";"u2";"u3";"r1";"r2";"r3"]
         for i in ids do
             let r = i+4
             yield altRow i
                 [for j in 0..3 do
                      for k in 0..2 do
                          let v,frac = cols[k]+string r,cols[k+3]+string r
                          let code =
                              match j with
                              | 0 -> $"B11+{k+1}*('Нагрузка'!C{14+i}-B11)"
                              | 1 -> $"IF({v}=B11,1,MIN(1,('Нагрузка'!B11-B11)/({v}-B11)))"
                              | 2 -> $"(2+('Нагрузка'!B{14+i}-2)*{frac})/6"
                              | _ -> $"MAX(0,1-{v}/'Нагрузка'!B11)"
                          yield formula code flow[i].[k].[j]]
         yield blank
         yield row [Text "Узлы, МБ";formula "SUM('Нагрузка'!D4:D5)" hostVolume]
         yield note "Область модели — два полных узловых класса, потребляющих не более суточного бюджета." ]
let prob k = $"'Оценки'!{cols[k]}18"
let riskSheet =
    sheet "Риск" (widths 21. 11 15.)
        [yield title "Один критерий · полнота архива"
         yield note "Параметры на листе «Оценки», строки 18–21. R1–R3 — потери по отдельным состояниям."
         yield header ["Вариант";"Ожидание";"СКО";"P порога";"Мода";"R1";"R2";"R3";"Вальд";"Сэвидж ↓";"Гурвиц";"Ходжес–Леман"]
         for i in ids do
             let r = i+4
             let series = $"'Поток'!H{r}:J{r}"
             let terms f = [for k in 0..2 -> f $"'Поток'!{cols[k+6]}{r}" (prob k)] |> String.concat "+"
             let var = terms (fun u p -> $"{p}*({u}-B{r})^2")
             yield altRow i
                 [yield formula $"SUMPRODUCT({series},'Оценки'!B18:D18)" risk[i].[0]
                  yield formula $"SQRT({var})" risk[i].[1]
                  yield formula (terms (fun u p -> $"IF({u}>='Оценки'!B19,{p},0)")) risk[i].[2]
                  yield formula $"INDEX({series},1,MATCH(MAX('Оценки'!B18:D18),'Оценки'!B18:D18,0))" risk[i].[3]
                  for k in 0..2 do
                      let c = cols[k+6]
                      yield formula $"MAX('Поток'!{c}4:{c}9)-'Поток'!{c}{r}" regrets[i].[k]
                  yield formula $"MIN({series})" decisions[i].[0]
                  yield formula $"MAX(F{r}:H{r})" decisions[i].[1]
                  yield formula $"'Оценки'!B20*I{r}+(1-'Оценки'!B20)*MAX({series})" decisions[i].[2]
                  yield formula $"'Оценки'!B21*B{r}+(1-'Оценки'!B21)*I{r}" decisions[i].[3]] ]
let multiSheet =
    sheet "Два уровня" (widths 20. 10 16.)
        [yield title "Сначала снимается неопределённость по каждому из критериев, затем вычисляется сумма"
         yield note "Столбцы H–J сравнивают только среди прошедших ограничение K = 1."
         yield header ["Вариант";"E(u)";"E(r)";"min u";"min r";"H(u)";"H(r)";"Ожидание";"Минимум";"Ходжес–Леман";"Допуск"]
         for i in ids do
             let r = 4+i
             let rs = $"'Поток'!K{r}:M{r}"
             let vals = localResults[i]
             yield altRow i
                 [yield formula $"'Риск'!B{r}" vals[0].[2]
                  yield formula $"SUMPRODUCT({rs},'Оценки'!B18:D18)" vals[0].[3]
                  yield formula $"'Риск'!I{r}" vals[1].[2]
                  yield formula $"MIN({rs})" vals[1].[3]
                  yield formula $"'Риск'!L{r}" vals[2].[2]
                  yield formula $"'Оценки'!B21*C{r}+(1-'Оценки'!B21)*E{r}" vals[2].[3]
                  for k in 0..2 do
                      yield formula $"SUMPRODUCT('Оценки'!D{r}:E{r},'Оценки'!D13:E13)+SUMPRODUCT({cols[2*k]}{r}:{cols[2*k+1]}{r},'Оценки'!F13:G13)+'Оценки'!H{r}*'Оценки'!H13" multi[i].[k]
                  yield formula $"IF(D{r}>=4/6,1,0)" (if List.contains i admissible then 1m else 0m)] ]
let fuzzySheet =
    sheet "Вывод" (widths 21. 10 15.)
        [yield title "Нечёткий вывод · Мамдани и треугольная свёртка"
         yield note "Сетка метода трапеций приведена ниже. Если площадь равна нулю, результат не определён."
         yield header ["Вариант";"q";"r";"Низкий";"Средний";"Высокий";"Мамдани";"Левая";"Мода";"Правая";"Центр"]
         for i in ids do
             let r,c = i+4,cols[i]
             let y = fuzzy[i]
             let tri low =
                 [for h in cols[..6] do
                      let x = $"'Оценки'!{h}{r}"
                      let t = if low then $"0.9*MAX(0,{x}-0.1)" else $"1.1*MIN(1,{x}+0.1)"
                      yield $"'Оценки'!{h}13*{t}"] |> String.concat "+"
             let denom = $"SUMPRODUCT({c}13:{c}213,H13:H213)"
             yield altRow i
                 [formula $"SUMPRODUCT('Оценки'!B{r}:F{r},'Оценки'!B13:F13)/SUM('Оценки'!B13:F13)" y[0]
                  formula $"SUMPRODUCT('Оценки'!G{r}:H{r},'Оценки'!G13:H13)/SUM('Оценки'!G13:H13)" y[1]
                  formula $"1-MAX(B{r},C{r})" y[2]
                  formula $"MAX(MIN(B{r},1-C{r}),MIN(C{r},1-B{r}))" y[3]
                  formula $"MIN(B{r},C{r})" y[4]
                  formula $"IF({denom}=0,NA(),SUMPRODUCT({c}13:{c}213,A13:A213,H13:H213)/{denom})" y[5]
                  formula (tri true) triangles[i].[0];formula $"'Выбор'!B{r}" triangles[i].[1]
                  formula (tri false) triangles[i].[2];formula $"AVERAGE(H{r}:J{r})" (List.average triangles[i])]
         yield blank
         yield note "Столбцы B–G — агрегированные степени принадлежности для каждого варианта."
         yield header (["t"] @ List.map alt ids @ ["Множитель"])
         for k in 0..200 do
             let t,a = decimal k/200m,k+13
             yield row [yield Fixed t
                        for i in ids do
                            let r = i+4
                            yield formula $"MAX(MIN(D{r},MAX(0,1-2*A{a})),MIN(E{r},1-ABS(2*A{a}-1)),MIN(F{r},MAX(0,2*A{a}-1)))" (envelope fuzzy[i].[2..4] t)
                        yield Fixed (if k=0 || k=200 then 0.5m else 1m)] ]
let methodSheet =
    sheet "Баллы" (widths 22. 15 15.)
        [yield title "Коэффициенты по исходным баллам · каждый критерий обрабатывается отдельно"
         yield note "B–E — веса после шага. F–K — средние оценки на входе в шаг. L–O — значения до нормировки. Для новых данных пересоберите книгу."
         yield header (["Шаг"] @ codes @ List.map alt ids @ ["h1";"h2";"h3";"h4";"Сдвиг"])
         let mutable r = 3
         for j in dimensions do
             for k in 0..2 do
                 let name = ["ЕК";"РА";"РМ"].[k]
                 let m = Model.ballots[j]
                 for t,c in List.indexed runs[j].[k] do
                     r <- r+1
                     if t=0 then yield row (Text $"K{j+1} {name} 0" :: List.map Fixed c)
                     else
                         let prev = runs[j].[k].[t-1]
                         let y = rankMean m prev
                         let shifts = [for h in cols[..3] -> $"ABS({h}{r}-{h}{r-1})"] |> String.concat ","
                         yield row
                             [yield Text $"K{j+1} {name} {t}"
                              for e in experts do yield formula $"{col (11+e)}{r}/SUM(L{r}:O{r})" c[e]
                              for i in ids do
                                  let a = 12+j*9+i
                                  yield formula $"SUMPRODUCT(B{r-1}:E{r-1},'Согласие'!B{a}:E{a})" y[i]
                              for e in experts do
                                  let f = [for i in ids do
                                               let a,b = $"'Согласие'!{cols[e]}{12+j*9+i}",$"{col (5+i)}{r}"
                                               yield if k=0 then $"{a}*{b}" else $"ABS({a}-{b})"] |> String.concat "+"
                                  let d = 1m/(0.01m+List.sum (List.map2 (fun a b -> abs(a-b)) y m[e]))
                                  let v = $"{cols[e]}{r-1}"
                                  yield match k with
                                        | 0 -> formula f (dot y m[e])
                                        | 1 -> formula $"{v}+1/(0.01+{f})" (prev[e]+d)
                                        | _ -> formula $"{v}/(0.01+{f})" (prev[e]*d)
                              yield formula $"MAX({shifts})" (stepError c prev)]
         yield blank
         for name,values in ["По баллам",expertValues;"Фиксированные шкалы",fixedValues] do
             yield header ([name] @ List.map alt ids)
             for n,vals in List.zip ["Равные";"20/30/30/20";"ЕК";"РА";"РМ"] values do yield row (Text n :: List.map Fixed vals)
         yield note "Две итоговые таблицы получены в Model.fsx на момент формирования книги." ]
let exactSheet =
    sheet "Перебор" (widths 22. 9 15.)
        [yield title "Точный расчёт в Model.fsx · значения на момент формирования книги"
         yield note "Медиана Кемени среди 4683 полных ранжировок со связями. В B и C — минимум суммы расстояний и число решений."
         yield header ["Группа";"Минимум";"Решений";"A1";"A2";"A3";"A4";"A5";"A6"]
         for name,(cost,rs) in List.zip codes bySource.Value do
             yield row ([Text name; Fixed (decimal cost); Fixed (decimal rs.Length)] @ (List.map (decimal >> Fixed) rs.Head))
         match overall.Value with
         | Some(cost,rs) -> yield row ([Text "Обобщение";Fixed (decimal cost);Fixed (decimal rs.Length)] @ (List.map (decimal >> Fixed) rs.Head))
         | None -> yield note "Первый этап неоднозначен, единый итог не задан."
         yield note "Для каждой группы показан первый оптимальный порядок. Номера равных позиций означают один класс."
         yield header ["Признак";"Минимум";"Решений";"S ≥ набл.";"Всего";"p"]
         for j in dimensions do
             let a,b = permutation j
             let cost,rs = byQuestion.Value[j]
             yield row [Text criteria[j];Fixed (decimal cost);Fixed (decimal rs.Length);Fixed (decimal a);Fixed (decimal b)
                        if concordance separate[j]=None then Text "н/д" else Fixed (decimal a/decimal b)] ]
let sensitivity =
    let leader = 1
    sheet "Устойчивость" (widths 23. 6 14.)
        [yield title "09   /   Смена приоритетов"
         yield note "Разность полезностей двух указанных вариантов. Доля от нуля до единицы задаёт точку их равенства."
         yield header ["Переход";"Начало";"Конец";"Доля"]
         for s,j in [1,1-leader;2,2] do
             let r = 3+s
             let a,b = baseValues[leader]-baseValues[j],scenarios[s].[leader]-scenarios[s].[j]
             let c = cols[s]
             let code = $"IF(OR(B{r}=C{r},B{r}*C{r}>0),\"нет\",B{r}/(B{r}-C{r}))"
             yield row [Text $"P1 → P{s+1}, A{leader+1}–A{j+1}";formula $"'Выбор'!B{leader+4}-'Выбор'!B{j+4}" a
                        formula $"'Выбор'!{c}{leader+4}-'Выбор'!{c}{j+4}" b
                        if a=b || a*b>0m then label code "нет" else formula code (a/(a-b))]
         yield blank
         yield header (["Без источника"] @ List.map alt ids)
         for b,(name,_) in List.indexed controls do
             let v = leaveOut b
             yield row (Text name :: [for i in ids -> formula $"'Пересчёт'!I{resultRow b+i}" v[i]]) ]

// Отдельные листы для перехода от исходных критериев к полному протоколу выбора.
let whole code v = IntegerFormula(code,v)
let optionHeader = List.map alt ids
let matricesSheet =
    sheet "Критерии" (widths 26. 10 14.)
        [yield title "Критерии × альтернативы"
         yield note "Исходные значения. K1–K4 — ранги ЕК, K5 — классы, K6 — МБ/сут, K7 — замены."
         yield header ("Критерий"::optionHeader)
         for j in 0..6 do
             yield row (Text criteria[j] :: [for i in ids -> formula $"'Веса'!{col (9+j)}{117+i}" sourceMatrix[j].[i]])
         yield note "Обращение по Сэвиджу. Для минимизируемых показателей из максимума вычитается текущее значение."
         yield header ("Критерий"::optionHeader)
         for j in 0..6 do
             let r = 4+j
             yield row (Text criteria[j] :: [for i in ids do
                                                let x = $"{cols[i]}{r}"
                                                yield formula (if j=4 then x else $"MAX(B{r}:G{r})-{x}") savageMatrix[j].[i]])
         yield note "Полная нормировка. У постоянных критериев нулевой вес."
         yield header (["Критерий"] @ optionHeader @ ["Вес"])
         for j in 0..6 do
             let r = 13+j
             yield row ([Text criteria[j]] @ [for i in ids -> formula $"IF(MAX(B{r}:G{r})=MIN(B{r}:G{r}),0,({cols[i]}{r}-MIN(B{r}:G{r}))/(MAX(B{r}:G{r})-MIN(B{r}:G{r})))" scores[i].[j]]
                        @ [formula $"'Оценки'!{cols[j]}13" baseWeights[j]])
         yield note "Лексикографический отбор. B–F — строгий порядок, G–K — уступка 0,35 на каждом шаге. Единица означает прохождение шага."
         yield header (["Вариант"] @ [for a in ["Строго";"Уступка"] do for j in lexOrder -> a+" "+criteria[j]])
         for i in ids do
             yield altRow i
                 [for t in 0..1 do
                      let tolerance = [0m;0.35m].[t]
                      let history = lexicographic tolerance
                      let allowance = if t=0 then "0" else "0.35"
                      for k,j in List.indexed lexOrder do
                          let r,prev = 22+j,col (5*t+k)
                          let ok l = if k=0 then "1" else $"{prev}{31+l}"
                          let terms = [for l in ids -> $"{cols[l]}{r}*{ok l}"] |> String.concat ","
                          yield whole $"IF(AND({ok i}=1,{cols[i]}{r}>=MAX({terms})-{allowance}-1E-10),1,0)" (flag (List.contains i history[k+1]))]
         yield note "Для главной цели среди вариантов без замены агента и с потоком в пределах бюджета сравнивается охват. Отсев обозначен −1."
         yield header ("Главная цель"::optionHeader)
         yield row (Text "Классы" :: [for i in ids do
                                        let c = cols[i]
                                        let q = raw i
                                        yield whole $"IF(AND({c}9<='Нагрузка'!B11,{c}10=0),{c}8,-1)" (if q[1]<=budget && q[2]=0m then q[0] else -1m)]) ]
let measuresSheet =
    sheet "Показатели" (widths 21. 9 16.)
        [for j in 0..1 do
             let yz = [payoffs;reserve].[j]
             let a,b = if j=0 then "H","J" else "K","M"
             yield title (if j=0 then "Полнота архива" else "Свободная доля бюджета")
             yield note "Стандартное отклонение и наибольший проигрыш минимизируются. Для порога 0,8 по резерву ни один профиль не достигает цели."
             yield header (["Вариант"] @ singleRules @ ["Лучший исход"])
             for i in ids do
                 let k,r = 4+i,4+i+9*j
                 let range = $"'Поток'!{a}{k}:{b}{k}"
                 let m = riskBlocks[j].[i]
                 let terms f = [for l in 0..2 -> f (col (7+3*j+l)) l] |> String.concat "+"
                 let var = terms (fun c l -> $"{prob l}*('Поток'!{c}{k}-B{r})^2")
                 let losses = [for l in 0..2 do
                                   let c = col (7+3*j+l)
                                   yield $"MAX('Поток'!{c}4:{c}9)-'Поток'!{c}{k}"] |> String.concat ","
                 yield altRow i
                     [formula $"SUMPRODUCT({range},'Оценки'!B18:D18)" m[0]
                      formula $"SQRT({var})" m[1]
                      formula (terms (fun c l -> $"IF('Поток'!{c}{k}>='Оценки'!B19,{prob l},0)")) m[2]
                      formula $"INDEX({range},1,MATCH(MAX('Оценки'!B18:D18),'Оценки'!B18:D18,0))" m[3]
                      formula $"MIN({range})" m[4]
                      formula $"MAX({losses})" m[5]
                      formula $"'Оценки'!B20*F{r}+(1-'Оценки'!B20)*J{r}" m[6]
                      formula $"'Оценки'!B21*B{r}+(1-'Оценки'!B21)*F{r}" m[7]
                      formula $"MAX({range})" (List.max yz[i])]
         for j in 0..1 do
             yield note (if j=0 then "Выбор по полноте, включая равные результаты" else "Выбор по резерву, включая равные результаты")
             yield header (["Вариант"] @ singleRules)
             for i in ids do
                 let r = 4+9*j
                 yield altRow i
                     [for k in 0..7 do
                          let c = cols[k]
                          let f = if k=1 || k=5 then "MIN" else "MAX"
                          yield whole $"IF(ABS({c}{r+i}-{f}({c}{r}:{c}{r+5}))<=1E-10,1,0)" (flag (List.contains i singleWinners[j].[k]))] ]
let groupLabel s = ["I";"II";"III"].[s-1]
let sweepSheet =
    sheet "Сетка" ([16.;10.;10.;10.;12.] @ List.replicate 17 14.)
        [yield title "Универсальный критерий • 1 111 наборов, по шесть комплексов в каждом"
         yield note "Параметры на границах β = 0 и β = 1, которые не входят в формулу, записаны нулями. N и O отмечают все лучшие варианты. P–V — вспомогательные столбцы."
         yield header ["Ситуация";"β";"α1";"α2";"Код";"Полнота";"Резерв";"K3";"K4";"K7";"Допуск";"Сумма";"К идеалу";"По сумме";"По идеалу";"K3 доп.";"K4 доп.";"u доп.";"r доп.";"K7 доп.";"U доп.";"d доп."]
         for n,t in List.indexed trials.Value do
             let first = 4+6*n
             for i in ids do
                 let r,k = first+i,4+i
                 let localCalc m =
                     let source c = $"'Показатели'!{c}{m}"
                     let avg,sd,high,low = source "B",source "C",source "J",source "F"
                     $"(1-B{r})*((1-C{r})*{avg}-C{r}*{sd})+B{r}*((1-D{r})*{high}+D{r}*{low})"
                 let indices = ["H";"I";"F";"G";"J"]
                 let weighted f =
                     [for j,x in List.indexed indices do
                          let c = col (15+j)
                          yield f $"'Оценки'!{cols[j+2]}13" $"{x}{r}" $"MAX({c}{first}:{c}{first+5})"] |> String.concat "+"
                 let eligible = List.contains i admissible
                 let ifOK c v miss = formula $"IF(K{r}=1,{c}{r},{miss})" (if eligible then v else decimal miss)
                 yield row
                     [yield Text (groupLabel t.Situation)
                      yield Scalar t.Beta;yield Scalar t.A1;yield Scalar t.A2;yield Text (alt i)
                      yield formula (localCalc k) t.Local[i].[2];yield formula (localCalc (k+9)) t.Local[i].[3]
                      for j in [2;3;6] do yield formula $"'Оценки'!{cols[j]}{k}" scores[i].[j]
                      yield whole $"'Два уровня'!K{k}" (flag eligible)
                      yield formula (weighted (fun w x _ -> $"{w}*{x}")) t.Sum[i]
                      yield formula (weighted (fun w x best -> $"({w}*({best}-{x}))^2")) t.Distance[i]
                      yield whole $"IF(AND(K{r}=1,ABS(L{r}-MAX(U{first}:U{first+5}))<=1E-10),1,0)" (flag (List.contains i t.BySum))
                      yield whole $"IF(AND(K{r}=1,ABS(M{r}-MIN(V{first}:V{first+5}))<=1E-10),1,0)" (flag (List.contains i t.ByIdeal))
                      for j,x in List.indexed indices do yield ifOK x t.Local[i].[j] -2
                      yield ifOK "L" t.Sum[i] -2;yield ifOK "M" t.Distance[i] 10] ]
let reportSheet =
    sheet "Сводка" (widths 29. 8 13.)
        [yield title "Число выборов каждого комплекса"
         yield note "Три ситуации. Частоты по двум правилам считаются раздельно. В столбце H указано число наборов параметров."
         yield header (["Ситуация и правило"] @ optionHeader @ ["Наборов"])
         for s,(start,count) in List.indexed [4,11;70,11;136,1089] do
             let stop = start+count*6-1
             for h,(name,c) in List.indexed ["сумма","N";"идеал","O"] do
                 yield row ([Text (groupLabel(s+1)+" • "+name)] @
                             [for i in ids -> whole $"SUMIF('Сетка'!E{start}:E{stop},{cols[i]}3,'Сетка'!{c}{start}:{c}{stop})" frequencyBySituation.Value[2*s+h].[i]] @
                             [Scalar (decimal count)])
         yield blank
         yield note "Однокритериальный выбор. По каждой строке учитываются все совпавшие максимумы или минимумы, в том числе при полной ничьей."
         yield header ("Ситуация и показатель"::optionHeader)
         for s,(a,b) in List.indexed ["B","E";"F","G";"H","I"] do
             for j in 0..1 do
                 let values = (bySituation singleWinners[j])[s]
                 let name = groupLabel(s+1)+(if j=0 then " • полнота" else " • резерв")
                 yield row (Text name :: [for i in ids do
                                              let r = 21+8*j+i
                                              yield whole $"SUM('Показатели'!{a}{r}:{b}{r})" values[i]])
         yield blank
         yield note "Выбор при определённости. Последняя строка считает только правила, отобравшие от одного до пяти вариантов."
         yield header (["Принцип"] @ optionHeader @ ["Отобрано"])
         for j,name in List.indexed principleLabels do
             let n = 22+j
             yield row ([Text name] @
                        [for i in ids do
                             let r,c = 4+i,cols[i]
                             let compare column fn = $"ABS('Выбор'!{column}{r}-{fn}('Выбор'!{column}4:{column}9))<=1E-10"
                             let test =
                                 match j with
                                 | 0 -> compare "B" "MAX"
                                 | 1 -> compare "E" "MIN"
                                 | 2 -> compare "F" "MAX"
                                 | 3 -> $"'Выбор'!I{r}=1"
                                 | 4 -> $"'Выбор'!G{r}<=1E-10"
                                 | 5 -> $"'Выбор'!G{r}<=0.22+1E-10"
                                 | 6 -> compare "H" "MAX"
                                 | 7 -> $"AND('Критерии'!{c}39>=0,'Критерии'!{c}39=MAX('Критерии'!B39:G39))"
                                 | 8 -> $"'Критерии'!F{31+i}=1"
                                 | _ -> $"'Критерии'!K{31+i}=1"
                             yield whole $"IF({test},1,0)" (flag (List.contains i principles[j]))] @
                        [whole $"SUM(B{n}:G{n})" (decimal principles[j].Length)])
         yield row (Text "Число выборов" :: [for i in ids -> whole $"SUMIF(H22:H31,\"<6\",{cols[i]}22:{cols[i]}31)" ruleTotals[i]]) ]

// Печатные таблицы используют те же данные, что и листы с расчётами.
// Строки 5–11, 16–22 и 27–33 соответствуют трём матрицам главы 3.
let normalization =
    let labels =
        ["Системные журналы"; "Журналы приложений"; "Сетевые пакеты"; "Работа с тревогами"
         "Охват классов записей"; "Объём потока"; "Замена агента"]
    let units = ["ранг ↓"; "ранг ↓"; "ранг ↓"; "ранг ↓"; "классы ↑"; "МБ/сут ↓"; "шт. ↓"]
    let groupHeader first last =
        header [first; ""; "Wazuh"; ""; ""; "OSSEC"; ""; ""; last]
    let codes = [""; ""] @ optionHeader @ [""]
    let caption s = {Style=3; Cells=[Text s]}
    sheet "Нормализация" ([35.; 8.] @ List.replicate 6 11.5 @ [14.])
        [yield title "Выбор комплекса обнаружения вторжений при определённости"
         yield caption "1. Обобщённая таблица критериев и альтернатив"
         yield groupHeader "Критерий" "Исходный вес P1"
         yield header (["Название и единица"; "Код"] @
                       [for i in ids -> alt i + "\n" + ["Suricata"; "Zeek"; "Snort"].[i%3]] @ [""])
         for j in 0..6 do
             yield row ([Text (labels[j]+", "+units[j]); Text criteria[j]] @
                        [for i in ids -> formula $"'Критерии'!{cols[i]}{4+j}" sourceMatrix[j].[i]] @
                        [formula $"'Оценки'!{cols[j]}25" nominalBase[j]])
         yield blank
         yield caption "2. Преобразование по Сэвиджу"
         yield groupHeader "Критерий" "Исходный максимум"
         yield header codes
         for j in 0..6 do
             yield row ([Text labels[j];Text criteria[j]] @
                        [for i in ids -> formula $"'Критерии'!{cols[i]}{13+j}" savageMatrix[j].[i]] @
                        [formula $"MAX(C{5+j}:H{5+j})" (List.max sourceMatrix[j])])
         yield note "Из максимума вычитается исходное значение. Для K5 больший охват предпочтителен, поэтому значения сохраняются."
         yield caption "3. Полная нормализация и пересчёт весов"
         yield groupHeader "Критерий" "Итоговый вес P1"
         yield header codes
         for j in 0..6 do
             yield row ([Text labels[j];Text criteria[j]] @
                        [for i in ids -> formula $"'Критерии'!{cols[i]}{22+j}" scores[i].[j]] @
                        [formula $"'Критерии'!H{22+j}" baseWeights[j]])
         yield note "Если все значения в строке совпадают, вес критерия равен нулю. Сумма весов остальных критериев равна единице."
         yield caption "4. Выбор по принципам оптимальности"
         yield groupHeader "Принцип" "Выбрано"
         yield header codes
         for j,name in List.indexed principleLabels do
             yield row ([Text name;Text ""] @
                        [for i in ids -> whole $"'Сводка'!{cols[i]}{22+j}" (flag (List.contains i principles[j]))] @
                        [whole $"'Сводка'!H{22+j}" (decimal principles[j].Length)])
         yield row ([Text "Число выборов";Text ""] @ [for i in ids -> whole $"'Сводка'!{cols[i]}32" ruleTotals[i]])
         yield note "Единица означает выбор комплекса. В итоге учтены только принципы, по которым выбрано от одного до пяти комплексов." ]

let mainNs = XNamespace.Get "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
let relNs = XNamespace.Get "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
let packageRelNs = XNamespace.Get "http://schemas.openxmlformats.org/package/2006/relationships"
let typesNs = XNamespace.Get "http://schemas.openxmlformats.org/package/2006/content-types"

let attribute name value = XAttribute(XName.Get name, value)
let element (ns: XNamespace) name (content: obj list) = XElement(ns + name, content |> List.toArray)
let main name content = element mainNs name content
let invariant (value: decimal) = value.ToString(CultureInfo.InvariantCulture)

// Стили регистрируются по мере обхода листов, чтобы одинаковые ячейки
// во всех 1 111 блоках сетки ссылались на одну и ту же запись cellXfs.
let formats = Collections.Generic.Dictionary<int*int*int*int*string,int>()
let style font fill border number align =
    let key = font,fill,border,number,align
    match formats.TryGetValue key with
    | true,id -> id
    | _ ->
        let id = formats.Count
        formats.Add(key,id)
        id
style 0 0 0 0 "general" |> ignore

let styles () =
    let group name (items: XElement list) =
        main name ([attribute "count" items.Length :> obj] @ List.map box items)
    let font family size bold =
        main "font" [if bold then yield main "b" []
                     yield main "sz" [attribute "val" size]
                     yield main "color" [attribute "rgb" "FF000000"]
                     yield main "name" [attribute "val" family]]
    let times = font "Times New Roman"
    let fill rgb =
        main "fill" [main "patternFill" [attribute "patternType" "solid";
                                        main "fgColor" [attribute "rgb" rgb];
                                        main "bgColor" [attribute "indexed" 64]]]
    let border top bottom =
        let edge side kind =
            if kind="" then main side []
            else main side [attribute "style" kind;main "color" [attribute "rgb" "FF000000"]]
        let side = if top="" then "" else "thin"
        main "border" [edge "left" side; edge "right" side; edge "top" top; edge "bottom" bottom; main "diagonal" []]
    let xf (f,p,b,num,align) =
        main "xf" [attribute "xfId" 0;attribute "fontId" f;attribute "fillId" p
                   attribute "borderId" b;attribute "numFmtId" num
                   attribute "applyFont" 1;attribute "applyAlignment" 1
                   attribute "applyFill" 1;attribute "applyBorder" 1;attribute "applyNumberFormat" 1
                   main "alignment" [attribute "horizontal" align;attribute "vertical" "center"
                                     attribute "wrapText" (if align="general" then 0 else 1)]]
    let xfs = formats |> Seq.sortBy (fun pair -> pair.Value) |> Seq.map (fun pair -> xf pair.Key) |> Seq.toList
    main "styleSheet" [
        group "numFmts" [for i,s in List.indexed ["0.000";"0.0000";"0.000000";"0.00E+00"] ->
                            main "numFmt" [attribute "numFmtId" (164+i);attribute "formatCode" s]]
        group "fonts" [times 12 false;times 12 true;times 14 true;times 11 false
                       font "Calibri" 10 false;font "Calibri" 10 true;times 11 true]
        group "fills" [main "fill" [main "patternFill" [attribute "patternType" "none"]]
                       main "fill" [main "patternFill" [attribute "patternType" "gray125"]]
                       fill "FFFCE4D6";fill "FFC9DAF8";fill "FFFFC000";fill "FFD9D9D9"]
        group "borders" [border "" "";border "thin" "thin";border "medium" "thin"
                         border "thin" "medium";border "medium" "medium"]
        group "cellStyleXfs" [main "xf" [attribute "numFmtId" 0;attribute "fontId" 0;attribute "fillId" 0;attribute "borderId" 0]]
        group "cellXfs" xfs
        group "cellStyles" [main "cellStyle" [attribute "name" "Normal";attribute "xfId" 0;attribute "builtinId" 0]]
        group "dxfs" [main "dxf" [main "fill" [main "patternFill" [main "bgColor" [attribute "rgb" "FFE2EFDA"]]]]]
    ]

// Точность отображения не меняет ни формул, ни записанных значений.
let numberFormat name r j cell =
    match cell with
    | Text _ | LabelFormula _ -> 0
    | IntegerFormula _ -> 1
    | Input _ when name="Нагрузка" && j=1 -> 3
    | Input _ when name="Оценки" && r<>12 -> 2
    | Input _ | Scalar _ -> 0
    | _ ->
        match name with
        | "Нормализация" when (r>=9 && r<=11 && j<8) || (r>=20 && r<=22) -> 1
        | "Нормализация" -> 165
        | "Критерии" when (r>=8 && r<=10) || (r>=17 && r<=19) -> 1
        | "Нагрузка" when j<4 -> 1
        | "Анкеты" -> 2
        | "Перебор" when j<>5 || r<11 -> 1
        | "Ранги" when r=10 -> 1
        | "Сетка" when j=11 || j=12 -> 165
        | "Два уровня" when j=10 -> 1
        | "Выбор" when j=8 -> 1
        | "Баллы" when j=15 -> 167
        | "Веса" | "Пересчёт" when j=5 && (r-4)%124<112 && (r-4)%28>=7 && (r-4)%28<=26 -> 167
        | "Веса" | "Пересчёт" | "Баллы" -> 166
        | "Итоги" | "Выбор" | "Риск" | "Оценки" | "Устойчивость" | "Два уровня" -> 165
        | _ -> 164

let renderCell r j id cell =
    let attrs = [ attribute "r" (col j + string r) :> obj; attribute "s" id ]
    let content : obj list =
        match cell with
        | Text "" -> []
        | Text value -> [attribute "t" "inlineStr";main "is" [main "t" [value]]]
        | Scalar value | Fixed value | Input value -> [main "v" [invariant value]]
        | IntegerFormula (code,cached) | NumberFormula (code,cached) ->
            [main "f" [code]; main "v" [invariant cached]]
        | LabelFormula (code,cached) ->
            [attribute "t" "str";main "f" [code];main "v" [cached]]
    main "c" (attrs @ content)

// Сравниваем с точностью модели. При одинаковых значениях всей строки
// зелёный цвет не используется, поскольку критерий никого не выделяет.
let highlights name count =
    let best cell range funName =
        $"AND(ISNUMBER({cell}),MAX({range})-MIN({range})>1E-10,ABS({cell}-{funName}({range}))<=1E-10)"
    let byRow a b first last f =
        $"{a}{first}:{b}{last}",best $"{a}{first}" ("$"+a+string first+":$"+b+string first) f
    let byCol a b f = $"{a}4:{b}9",best $"{a}4" ($"{a}$4:{a}$9") f
    let maxRow = byRow "B" "G"
    let group = byRow "C" "H"
    let rules =
        match name with
        | "Нормализация" ->
            [group 5 8 "MIN";group 9 9 "MAX";group 10 11 "MIN";group 16 22 "MAX"
             group 27 33 "MAX";group 38 47 "MAX";group 48 48 "MAX"]
        | "Итоги" -> [byCol "B" "C" "MAX";byCol "D" "E" "MIN";byCol "F" "G" "MAX";maxRow 12 18 "MAX"]
        | "Сводка" -> [maxRow 4 9 "MAX";maxRow 13 18 "MAX";maxRow 22 31 "MAX";maxRow 32 32 "MAX"]
        | "Критерии" ->
            [maxRow 4 7 "MIN";maxRow 8 8 "MAX";maxRow 9 10 "MIN";maxRow 13 19 "MAX";maxRow 22 28 "MAX"
             "B31:K36","B31=1";maxRow 39 39 "MAX"]
        | "Показатели" -> ["B21:I26","AND(B21=1,SUM(B$21:B$26)<6)";"B29:I34","AND(B29=1,SUM(B$29:B$34)<6)"]
        | "Сетка" -> [$"L4:M{count}","N4=1";$"N4:O{count}","N4=1"]
        | "Выбор" -> [byCol "B" "D" "MAX";byCol "E" "E" "MIN";byCol "F" "F" "MAX";"I4:I9","I4=1"]
        | "Риск" -> [byCol "B" "B" "MAX";byCol "C" "C" "MIN";byCol "D" "E" "MAX";byCol "I" "I" "MAX"
                     byCol "J" "J" "MIN";byCol "K" "L" "MAX"]
        | "Два уровня" -> [("H4:J9","AND($K4=1,COUNTIFS($K$4:$K$9,1,H$4:H$9,\">\"&(H4+1E-10))=0)")]
        | "Баллы" -> [maxRow (count-11) (count-7) "MAX";maxRow (count-5) (count-1) "MAX"]
        | "Вывод" -> [byCol "G" "G" "MAX";byCol "K" "K" "MAX"]
        | "Устойчивость" -> [maxRow 8 11 "MAX"]
        | _ -> []
    [for i,(range,expr) in List.indexed rules ->
         main "conditionalFormatting" [attribute "sqref" range
                                       main "cfRule" [attribute "type" "expression";attribute "dxfId" 0
                                                      attribute "priority" (i+1);main "formula" [expr]]]]

let worksheet sheet =
    let name = sheet.Name
    let norm = name="Нормализация"
    let grid = name="Сетка"
    let dense = List.contains name ["Сетка";"Показатели";"Риск";"Два уровня";"Вывод";"Поток"]
    let iterations = List.contains name ["Веса";"Пересчёт";"Баллы"]
    let regular,bold = if dense then 4,5 elif iterations then 3,6 else 0,1
    let count = sheet.Rows.Length
    let visible = if grid then 15 else sheet.Rows |> List.map (fun x -> x.Cells.Length) |> List.max
    let widths =
        match name with
        | "Сетка" -> [14.;8.;8.;8.;9.;13.;12.;10.;10.;10.;11.;11.;12.;13.;14.] @ List.replicate 7 12.
        | "Сводка" -> widths 31. 7 12.
        | "Итоги" -> widths 30. 6 14.
        | "Баллы" | "Веса" | "Пересчёт" -> widths 25. 16 13.
        | "Анкеты" -> widths 22. 10 11.
        | "Нагрузка" -> widths 23. 9 11.
        | "Критерии" -> widths 20. 10 12.
        | _ when dense -> widths 14. (visible-1) 13.
        | _ -> sheet.Widths
    let cols =
        widths |> List.mapi (fun i width ->
            main "col" [attribute "min" (i+1);attribute "max" (i+1);attribute "width" width
                        attribute "customWidth" 1;attribute "hidden" (if grid && i>=15 then 1 else 0)] :> obj)
    let merges = ResizeArray<string>()
    let merge range = merges.Add range
    if norm then
        for r in [3;14;25;36] do
            let last = if r=3 then r else r+1
            merge $"A{r}:B{last}"
            merge $"C{r}:E{r}"
            merge $"F{r}:H{r}"
            merge $"I{r}:I{r+1}"
        for r in 38..48 do merge $"A{r}:B{r}"
    if name="Анкеты" then merge "B10:D10"
    if name="Ранги" then merge "A10:E10"
    let rows =
        sheet.Rows |> List.mapi (fun i contents ->
            let r = i+1
            let heading = contents.Style=2
            let line = contents.Cells.Length=1
            let label = match contents.Cells with Text t::_ -> t | _ -> ""
            let total = (norm && r=48) || (name="Сводка" && r=32)
            let summary = List.contains label ["Среднее";"Ранг группы";"Вес P1";"Кендалл W";"Обобщение"]
            let border =
                if line then 0
                elif grid && r>=4 then (if (r-4)%6=5 then 3 else 1)
                elif total then 4
                elif heading && not norm then 2
                elif norm && List.contains r [3;14;25;36] then 2
                elif norm && List.contains r [11;22;33;47] then 3
                else 1
            if line then merge $"A{r}:{col (visible-1)}{r}"
            let height =
                if contents.Cells.IsEmpty then 8
                elif contents.Style=1 then (if label.Length>68 then 43 else 27)
                elif contents.Style=3 then 24
                elif line then (if float label.Length > (List.take visible widths |> List.sum)*0.84 then 35 else 22)
                elif norm then (if r=4 then 35 elif total then 23 else 19)
                elif heading then (if grid || name="Анкеты" || name="Критерии" || name="Оценки" || name="Баллы" || name="Риск" || name="Два уровня" || name="Показатели" then 34 else 24)
                elif grid then 19
                elif iterations then 17
                elif dense then 18
                elif label.Length>21 then 32
                else 21
            let cells =
                contents.Cells |> List.mapi (fun j cell ->
                    let font,fill,align =
                        match contents.Style,cell with
                        | 1,_ -> 2,2,"center"
                        | 3,_ -> 1,0,"left"
                        | _ when line -> 3,0,"left"
                        | _ when total -> bold,4,"center"
                        | _ when heading -> bold,0,"center"
                        | _ when summary -> bold,5,"center"
                        | _,Input _ -> regular,3,"center"
                        | _ when j=0 && (norm || name="Сводка" || name="Итоги") -> regular,0,"left"
                        | _ -> regular,0,"center"
                    let fmt = numberFormat name r j cell
                    renderCell r j (style font fill border fmt align) cell :> obj)
            main "row" ([attribute "r" r :> obj;attribute "ht" height;attribute "customHeight" 1] @ cells) :> obj)
    let fixedRows = if norm then 1 else 3
    let fixedCols = if grid then 5 elif visible>10 then 1 else 0
    let zoom = if visible>12 then 80 elif visible>9 then 85 else 90
    let portrait = norm || name="Сводка" || name="Критерии"
    main "worksheet"
        [ yield main "sheetPr" [main "pageSetUpPr" [attribute "fitToPage" 1]]
          yield main "sheetViews"
                  [main "sheetView"
                     [attribute "workbookViewId" 0;attribute "zoomScale" zoom
                      main "pane"
                        [attribute "xSplit" fixedCols;attribute "ySplit" fixedRows
                         attribute "topLeftCell" (col fixedCols + string (fixedRows+1))
                         attribute "activePane" (if fixedCols=0 then "bottomLeft" else "bottomRight")
                         attribute "state" "frozen"]]]
          yield main "cols" cols
          yield main "sheetData" rows
          if grid then yield main "autoFilter" [attribute "ref" $"A3:O{count}"]
          yield main "mergeCells" ([attribute "count" merges.Count :> obj] @
                                   [for range in merges -> main "mergeCell" [attribute "ref" range] :> obj])
          yield! highlights name count |> List.map box
          yield main "printOptions" [attribute "horizontalCentered" 1]
          yield main "pageMargins" [attribute "left" 0.3;attribute "right" 0.3;attribute "top" 0.4
                                    attribute "bottom" 0.45;attribute "header" 0.2;attribute "footer" 0.2]
          yield main "pageSetup" [attribute "paperSize" 9;attribute "fitToWidth" 1
                                  attribute "fitToHeight" (if count<=50 then 1 else 0)
                                  attribute "orientation" (if portrait then "portrait" else "landscape")]
          yield main "headerFooter" [main "oddFooter" ["&LOpenSOC   /   &A&R&P"]] ]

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
                      main "definedNames"
                        [ for i, (_, sheet) in List.indexed sheetIds do
                              if sheet.Name="Сетка" || sheet.Name="Баллы" then
                                  yield main "definedName" [attribute "name" "_xlnm.Print_Titles";attribute "localSheetId" i
                                                            "'" + sheet.Name + "'!$1:$3"] ]
                      main "calcPr" [ attribute "calcMode" "auto"; attribute "fullCalcOnLoad" 1 ] ])
            for i, sheet in List.indexed sheets do
                write ("xl/" + sheetPath i) (worksheet sheet)
            write "xl/styles.xml" (styles ())

        File.Move(tempPath, outputPath, true)
    finally
        if File.Exists tempPath then File.Delete tempPath

let targetPath =
    if Array.contains "--published" fsi.CommandLineArgs then Path.Combine(__SOURCE_DIRECTORY__, "Группы.xlsx")
    else
        fsi.CommandLineArgs
        |> Array.tryItem 1
        |> Option.defaultValue (Path.Combine(__SOURCE_DIRECTORY__, "Расчёты.xlsx"))

writeWorkbook targetPath [ normalization; overview; reportSheet; matricesSheet; measuresSheet; sweepSheet; ballots; loadSheet; scoreSheet; rankSheet; pairSheet; choiceSheet; trafficSheet; riskSheet; multiSheet; methodSheet; exactSheet; fuzzySheet; sensitivity; iterationSheet true; agreementSheet; iterationSheet false ]
printfn "Книга Excel сохранена в %s" targetPath
