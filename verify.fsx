// Независимая сверка опубликованных данных. Не загружаем Model.fsx.
// Фактические значения читаются из OOXML, включая кэш формул после пересчёта.
open System
open System.Globalization
open System.Collections.Generic
open System.IO
open System.IO.Compression
open System.Xml.Linq

let args = fsi.CommandLineArgs[1..]
let defaultName = if Array.contains "--published" args then "Группы.xlsx" else "Расчёты.xlsx"
let file = args |> Array.tryFind (fun x -> x<>"--published") |> Option.defaultValue (Path.Combine(__SOURCE_DIRECTORY__,defaultName))
let require text condition = if not condition then failwith text
let ns = XNamespace.Get "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
let rel = XNamespace.Get "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
let attr n (x:XElement) = x.Attribute(XName.Get n).Value
let readWorkbook () =
    use zip = ZipFile.OpenRead file
    let xml path =
        use stream = zip.GetEntry(path).Open()
        XElement.Load stream
    let strings =
        if isNull (zip.GetEntry "xl/sharedStrings.xml") then [||]
        else (xml "xl/sharedStrings.xml").Elements(ns+"si") |> Seq.map (fun x -> x.Value) |> Seq.toArray
    let paths = (xml "xl/_rels/workbook.xml.rels").Elements() |> Seq.map (fun x -> attr "Id" x,attr "Target" x) |> dict
    let book = Dictionary<string,Dictionary<string,string>>()
    for sheet in (xml "xl/workbook.xml").Descendants(ns+"sheet") do
        let name = attr "name" sheet
        let path = paths[sheet.Attribute(rel+"id").Value]
        let tab = xml (if path.StartsWith("/") then path[1..] else "xl/"+path)
        let cells = Dictionary<string,string>()
        for c in tab.Descendants(ns+"c") do
            let key = attr "r" c
            let kind = c.Attribute(XName.Get "t")
            let v = c.Element(ns+"v")
            let value = if isNull v then "" else v.Value
            cells[key] <-
                match (if isNull kind then "" else kind.Value) with
                | "e" -> failwith $"{name}!{key} = {value}"
                | "s" -> strings[int value]
                | "inlineStr" -> c.Element(ns+"is").Value
                | _ -> value
        book.Add(name,cells)
    book
let book = readWorkbook()
let mutable compared = 0
let text (sheet:string) (key:string) (expected:string) =
    require $"{sheet}!{key} ожидается {expected}" (book[sheet].[key]=expected)
let check sheet row (first:char) (values:float[]) =
    for j in 0..values.Length-1 do
        let key = string (char (int first+j))+string row
        let cell = book[sheet].[key]
        let parsed,v = Double.TryParse(cell,NumberStyles.Float,CultureInfo.InvariantCulture)
        require $"{sheet}!{key} получено «{cell}», ожидается {values[j]}" (parsed && abs(v-values[j])<=1e-7)
        compared <- compared+1
let block sheet row col rows = Array.iteri (fun i a -> check sheet (row+i) col a) rows
let csv path =
    File.ReadAllLines(Path.Combine(__SOURCE_DIRECTORY__,path))[1..] |> Array.map (fun s -> s.Split ';')
let rawGroups = csv "groups.csv"
let data = rawGroups |> Array.map (fun a -> a[1..] |> Array.map float)
let terms = "EXO VLO LLO MEL MED MEH HGH VEH EXH".Split ' '
let provenance = csv "provenance.csv"
require "Число оценок" (provenance.Length=40 && data.Length=4)
for k in 0..39 do
    let g,h = k/10,k%10
    let item = provenance[k]
    let id = [|5;6;5;6;1;2;4;1;2;4|].[h]
    let score = int item[5]
    require $"Источник оценки {k+1}" (item[3] = $"IDS{id}/Ex{g+1}" && item[0] = $"G{g+1}" &&
        item[0]=rawGroups[g].[0] && terms[score-1]=item[4] && float score=data[g].[h])
    text "Анкеты" ("A"+string(g+4)) item[0]
block "Анкеты" 4 'B' data

let ids = [|0..5|]
let groups = [|0..3|]
let counts = [|5;6;3;5;6;3|]
let bytes = [|50*2000*800;50*500*800;1000*1000;60000*400;30000*500;25000*800|]
let raw = counts |> Array.mapi (fun i n -> [|float n;float (Array.sum bytes[..n-1])/1e6;float (i/3*50)|])
block "Нагрузка" 14 'B' raw
let sq (x:float) = x*x
let flag b = if b then 1. else 0.
let unitSum (a:float[]) = let s=Array.sum a in Array.map (fun v -> v/s) a
let dot (a:float[]) b = Array.map2 (*) a b |> Array.sum
let col j (a:float[][]) = Array.map (fun (r:float[]) -> r.[j]) a
let range (a:float[]) = Array.max a-Array.min a
let mix weights rows = Array.transpose rows |> Array.map (dot weights)
let variance a = let mean=Array.average a in Array.averageBy (fun v -> sq(v-mean)) a
let v = unitSum [|64.;45.;56.;61.|]
let nominal =
    [|Array.append (Array.map ((*) 0.6) v) [|0.2;0.1;0.1|]
      [|0.1;0.1;0.1;0.1;0.4;0.1;0.1|];[|0.1;0.1;0.1;0.1;0.1;0.4;0.1|]|]
let expanded =
    [|for j in groups -> [|for g in groups -> [|for i in ids -> data[g].[[|i/3;2+i/3;4+i%3;7+i%3|].[j]] |] |] |]
let rank (a:float[]) =
    let order = Array.sortDescending a
    a |> Array.map (fun x -> [|for k in 0..order.Length-1 do if order[k]=x then yield float (k+1)|] |> Array.average)
let kendall rows =
    let den = float (Array.length rows) * Array.sumBy variance rows
    if den=0. then None else Some (variance (Array.transpose rows |> Array.map Array.sum)/den)

// Собственный вектор матрицы Грама находим вращениями Якоби.
let principal (rows:float[][]) =
    let n = rows.Length
    let a = Array2D.init n n (fun i j -> dot rows[i] rows[j])
    let q = Array2D.init n n (fun i j -> flag (i=j))
    for sweep in 1..16 do
        for i in 0..n-2 do
            for j in i+1..n-1 do
                if abs a[i,j]>1e-13 then
                    let angle = 0.5*atan2 (2.*a[i,j]) (a[j,j]-a[i,i])
                    let c,s = cos angle,sin angle
                    let rot x y = c*x-s*y,s*x+c*y
                    for k in 0..n-1 do
                        let l,r = rot a[k,i] a[k,j]
                        a[k,i] <- l
                        a[k,j] <- r
                        let u,v = rot q[k,i] q[k,j]
                        q[k,i] <- u
                        q[k,j] <- v
                    for k in 0..n-1 do
                        let l,r = rot a[i,k] a[j,k]
                        a[i,k] <- l
                        a[j,k] <- r
    let j = [|0..n-1|] |> Array.maxBy (fun k -> a[k,k])
    unitSum q[*,j]
let panel (members:int[]) =
    let joint =
        [| for j in groups do
            let r = [|for g in members -> rank expanded[j].[g]|]
            let c = principal r
            let avg = mix c r
            if members=groups then
                check "Веса" (30+28*j) 'B' c
                check "Веса" (31+28*j) 'B' avg
                match kendall r with
                | None -> text "Согласие" ("F"+string(j+4)) "н/д"
                | Some w -> check "Согласие" (4+j) 'F' [|w|]
            yield avg |]
    let a = Array.append joint (Array.transpose raw)
    let signed = a |> Array.mapi (fun j xs -> if j=4 then xs else Array.map (~-) xs)
    let active j = range signed[j]>1e-12
    let x = signed |> Array.mapi (fun j xs -> Array.map (fun y -> if active j then (y-Array.min xs)/range xs else 0.) xs) |> Array.transpose
    let w = nominal |> Array.map (fun prior -> Array.mapi (fun j z -> if active j then z else 0.) prior |> unitSum)
    let u = w |> Array.map (fun row -> Array.map (dot row) x)
    a,x,w,u
let a,x,weights,u = panel groups
let w = weights[0]
let oriented = a |> Array.mapi (fun j ys -> if j=4 then ys else Array.map (fun y -> Array.max ys-y) ys)
for first,second,table,last in [4,5,a,nominal[0];13,16,oriented,Array.map Array.max a;22,27,Array.transpose x,w] do
    block "Критерии" first 'B' table
    block "Нормализация" second 'C' (Array.map2 (fun row z -> Array.append row [|z|]) table last)
block "Оценки" 4 'B' x
block "Оценки" 13 'B' weights
block "Выбор" 4 'B' (Array.transpose u)
let partial = [|for g in groups -> let _,_,_,p=panel (Array.except [g] groups) in p[0]|]
block "Итоги" 4 'B' (u[0] |> Array.map Array.singleton)
block "Итоги" 12 'B' (Array.append [|u[0]|] partial)
block "Устойчивость" 8 'B' partial
for r,j in [17,3;18,6] do
    let other = w |> Array.mapi (fun k v -> if k=j then 0. else v) |> unitSum
    check "Итоги" r 'B' (Array.map (dot other) x)
for s,j in [1,0;2,2] do
    let p,q = u[0].[1]-u[0].[j],u[s].[1]-u[s].[j]
    check "Устойчивость" (3+s) 'B' [|p;q|]
    if p=q || p*q>0. then text "Устойчивость" ("D"+string(3+s)) "нет"
    else check "Устойчивость" (3+s) 'D' [|p/(p-q)|]
let chosen maximum (xs:float[]) =
    let best = if maximum then Array.max xs else Array.min xs
    Array.map (fun z -> flag(abs(z-best)<=1e-10)) xs
let z = x |> Array.map (fun row -> Array.map2 (*) w row)
let metrics =
    [|for i in ids do
         let dominated = x |> Array.exists (fun b -> Array.forall2 (>=) b x[i] && Array.exists2 (>) b x[i])
         yield [|Array.map2 (fun a b -> sq(a-b)) z[i] w |> Array.sum;Array.sumBy sq z[i];range z[i].[2..]
                 Array.map2 ( ** ) x[i].[2..] w[2..] |> Array.fold (*) 1.;flag (not dominated)|]|]
block "Выбор" 4 'E' metrics
let lexical tol =
    let mutable active = ids
    for j in [4;3;2;5;6] do
        let best = active |> Array.map (fun i -> x[i].[j]) |> Array.max
        active <- active |> Array.filter (fun i -> x[i].[j]>=best-tol-1e-10)
    ids |> Array.map (fun i -> flag (Array.contains i active))
let rules =
    [|chosen true u[0];chosen false (col 0 metrics);chosen true (col 1 metrics);col 4 metrics
      col 2 metrics |> Array.map (fun d -> flag (d=0.));col 2 metrics |> Array.map (fun d -> flag (d<=0.22))
      chosen true (col 3 metrics);chosen true (raw |> Array.map (fun (r:float[]) -> if r[1]<=200. && r[2]=0. then r[0] else -1.))
      lexical 0.;lexical 0.35|]
let totals rows = rows |> Array.transpose |> Array.map Array.sum
let countsByRule = rules |> Array.filter (fun row -> range row>0.) |> totals
block "Сводка" 22 'B' rules
check "Сводка" 32 'B' countsByRule
block "Нормализация" 38 'C' (rules |> Array.map (fun row -> Array.append row [|Array.sum row|]))
check "Нормализация" 48 'C' countsByRule

// Мамдани. Вычисляем огибающую всех четырёх правил в каждом узле.
let fuzzy i =
    let avg lo hi = dot (unitSum w[lo..hi]) x[i].[lo..hi]
    let p,q = avg 0 4,avg 5 6
    let weights = [|for a in 0..1 do for b in 0..1 -> min [|1.-p;p|].[a] [|1.-q;q|].[b]|]
    let grid = [|for j in 0..200 -> float j/200.|]
    let membership =
        grid |> Array.mapi (fun j t ->
            let mu = weights |> Array.mapi (fun k h -> min h (1.-abs(2.*t-float(k/2+k%2)))) |> Array.max
            mu*(if j=0 || j=200 then 0.5 else 1.))
    let tri = [|for d in [-0.1;0.;0.1] -> (1.+d)*dot w (x[i] |> Array.map (fun v -> max 0. (min 1. (v+d))))|]
    [|yield! [|p;q;weights[0];max weights[1] weights[2];weights[3];dot grid (unitSum membership)|]
      yield! tri
      yield Array.average tri|]
let results = Array.map fuzzy ids
block "Вывод" 4 'B' results
require "Лидер по Мамдани" (Array.maxBy (fun i -> results[i].[5]) ids=0)

let pi = [|0.55;0.25;0.2|]
let flow =
    [|for i in ids do
         let vol = [|for k in [1.;2.;3.] -> 100.+k*(raw[i].[1]-100.)|]
         let fraction = vol |> Array.map (fun v -> min 1. (100./(v-100.)))
         let paid = fraction |> Array.map (fun f -> (2.+f*(raw[i].[0]-2.))/6.)
         let free = vol |> Array.map (fun v -> max 0. ((200.-v)/200.))
         yield Array.concat [vol;fraction;paid;free]|]
block "Поток" 4 'B' flow
let outcomes = [|for k in [6;9] -> flow |> Array.map (fun r -> r[k..k+2])|]
let measures =
    [|for j in 0..1 do
          let top = Array.transpose outcomes[j] |> Array.map Array.max
          yield [|for i in ids do
                       let y = outcomes[j].[i]
                       let avg,low,high = dot pi y,Array.min y,Array.max y
                       let sd = sqrt(dot pi (Array.map (fun x -> sq(x-avg)) y))
                       let lost = Array.map2 (-) top y
                       let first = [|avg;sd;dot pi (Array.map (fun v -> flag(v>=0.8)) y);y[0]|]
                       let rest = [|low;Array.max lost;0.6*low+0.4*high;(avg+low)*0.5|]
                       if j=0 then check "Риск" (4+i) 'B' (Array.concat [first;lost;rest])
                       yield Array.concat [first;rest;[|high|]]|]|]
for j in 0..1 do
    block "Показатели" (4+9*j) 'B' measures[j]
    let wins = [|for k in 0..7 -> chosen (k<>1 && k<>5) (col k measures[j])|]
    block "Показатели" (21+8*j) 'B' (Array.transpose wins)
    for k,subset in [0,wins[..3];1,wins[4..5];2,wins[6..]] do check "Сводка" (13+j+k*2) 'B' (totals subset)
let admissible i = Array.min outcomes[0].[i] >= 4./6.
let eligible = Array.filter admissible ids
let scores i a b = [|x[i].[2];x[i].[3];a;b;x[i].[6]|]
let utility = dot w[2..]
let local =
    [|for i in ids do
         let pair k = measures[0].[i].[k],measures[1].[i].[k]
         let pairs = Array.map pair [|0;4;7|]
         yield [|for a,b in pairs do yield a;yield b
                 for a,b in pairs do yield utility (scores i a b)
                 yield flag(admissible i)|]|]
block "Два уровня" 4 'B' local
for k in 6..8 do require "Лидер по допустимым" (Array.maxBy (fun i -> local[i].[k]) eligible=1)
require "Лидер без ограничения" (Array.maxBy (fun i -> local[i].[7]) ids=2)

// Сетка. Проверяем параметры, допустимость, обе функции и все ничьи.
let combinations =
    [|for a in 0..10 do yield 0,a,0
      for b in 0..10 do yield 10,0,b
      for t in 1..9 do for a in 0..10 do for b in 0..10 do yield t,a,b|]
require "Наборы параметров" ((Array.distinct combinations).Length=1111)
let freq = Array.init 6 (fun _ -> Array.zeroCreate<float> 6)
for n,(t,l,h) in Array.indexed combinations do
    let beta,alpha,loss = float t/10.,float l/10.,float h/10.
    let s = if t=0 then 0 elif t=10 then 1 else 2
    let reduce i j =
        let m = measures[j].[i]
        let q = m[0]-alpha*(m[0]+m[1])
        let hurwicz = m[8]-loss*(m[8]-m[4])
        q+beta*(hurwicz-q)
    let rows = [|for i in ids -> scores i (reduce i 0) (reduce i 1)|]
    let ideal = eligible |> Array.map (fun i -> rows[i]) |> Array.transpose |> Array.map Array.max
    let sum = Array.map utility rows
    let dist = rows |> Array.map (fun r -> Array.map2 (-) r ideal |> Array.map2 (*) w[2..] |> Array.sumBy sq)
    let best = eligible |> Array.map (fun i -> sum[i]) |> Array.max
    let near = eligible |> Array.map (fun i -> dist[i]) |> Array.min
    for i in ids do
        let r = 4+6*n+i
        let bySum = flag (admissible i && abs(sum[i]-best)<=1e-10)
        let byIdeal = flag (admissible i && abs(dist[i]-near)<=1e-10)
        freq[2*s].[i] <- freq[2*s].[i]+bySum
        freq[2*s+1].[i] <- freq[2*s+1].[i]+byIdeal
        text "Сетка" ("A"+string r) (String.replicate (s+1) "I")
        text "Сетка" ("E"+string r) $"A{i+1}"
        check "Сетка" r 'B' [|beta;alpha;loss|]
        let y=rows[i]
        check "Сетка" r 'F' [|y[2];y[3];y[0];y[1];y[4];flag(admissible i);sum[i];dist[i];bySum;byIdeal|]
block "Сводка" 4 'B' freq
require "Сумма" (totals [|freq[0];freq[2];freq[4]|]=[|1.;1110.;0.;0.;0.;0.|])
require "Идеал" (totals [|freq[1];freq[3];freq[5]|]=[|0.;1111.;0.;0.;0.;0.|])

// Полный перебор слабых порядков через все сюръекции на 1..k.
let comparePairs (a:float[]) = [|for i in ids do for j in i+1..5 -> sign (a[i]-a[j])|]
let orders =
    [|for k in 1..6 do
          for n in 0..pown k 6-1 do
              let a = Array.init 6 (fun j -> float (n/pown k j%k))
              if (Array.distinct a).Length=k then yield comparePairs a|]
require "Перебор 4 683 порядков" (orders.Length=4683)
for start,sets in [4,Array.transpose expanded;11,expanded] do
    for j,mat in Array.indexed sets do
        let preferences = Array.map comparePairs mat
        let costs =
            orders |> Array.map (fun p ->
                preferences |> Array.sumBy (fun q -> Array.map2 (-) p q |> Array.sumBy abs))
        let best = Array.min costs
        let matches = [|for i in 0..costs.Length-1 do if costs[i]=best then yield i|]
        check "Перебор" (start+j) 'B' [|float best;float matches.Length|]
        if start=4 then require "Первичная медиана" (matches=[|0|])
let rec arrangements (rows:float[][]) = seq {
    if rows.Length=0 then yield [||]
    else
        let a = rows[0].[..2]
        let options =
            [|for i in 0..2 do for j in 0..2 do if i<>j then yield [|a[i];a[j];a[3-i-j]|]|]
            |> Array.distinct
        for tail in arrangements rows[1..] do
            for row in options do yield Array.append [|row|] tail }
let methods j (scores:float[][]) =
    let ranks = Array.map rank scores
    block "Согласие" (12+9*j) 'F' (Array.transpose ranks)
    if j>=2 then
        let observed = Option.get (kendall ranks)
        let tests = arrangements ranks |> Seq.map (kendall >> Option.get) |> Seq.toArray
        let hits = Array.sumBy (fun x -> flag (x>=observed-1e-12)) tests
        check "Перебор" (11+j) 'D' [|hits;float tests.Length;hits/float tests.Length|]
    let equal = Array.create 4 0.25
    [| yield mix equal scores
       yield mix [|0.2;0.3;0.3;0.2|] scores
       for kind in ["ЕК";"РА";"РМ"] do
           let rec iterate step c =
               require $"Нет сходимости {kind}" (step<=500)
               let y = mix c scores
               let update g row =
                   let d = 1./(0.01+Array.sumBy abs (Array.map2 (-) row y))
                   if kind="ЕК" then dot y row elif kind="РА" then c[g]+d else c[g]*d
               let next = Array.mapi update scores |> unitSum
               let err = Array.map2 (-) c next |> Array.map abs |> Array.max
               if (if kind="ЕК" then err<1e-8 else err<=0.001) then step,next
               else iterate (step+1) next
           let steps,c = iterate 1 equal
           let lines =
               [|for KeyValue(key,value) in book["Баллы"] do
                     if key.StartsWith "A" && value.StartsWith($"K{j+1} {kind} ") then yield int key[1..]|]
           require "Сходимость по баллам" (lines.Length=steps+1)
           check "Баллы" (Array.max lines) 'B' c
           yield mix c scores |]
let scoresByMethod = Array.mapi methods expanded |> Array.transpose |> Array.map (mix v)
let fixedScale i value = 0.6*value+0.2*raw[i].[0]/6.+0.1*(1.-raw[i].[1]/200.)+0.1*(1.-raw[i].[2]/50.)
let start = (book["Баллы"].Keys |> Seq.map (fun k -> int k[1..]) |> Seq.max)-11
block "Баллы" start 'B' scoresByMethod
block "Баллы" (start+6) 'B' (scoresByMethod |> Array.map (Array.mapi (fun i y -> fixedScale i ((y-1.)/8.))))
let direct =
    [|for i in ids -> [|for g in groups -> (dot v (expanded |> Array.map (fun m -> m[g].[i]))-1.)/8.|]|]
block "Ранги" 4 'B' direct
check "Ранги" 11 'B' [|Option.get (kendall (Array.transpose direct |> Array.map rank))|]
for i in ids do check "Оценки" (4+i) 'I' [|fixedScale i (Array.average direct[i])|]
printfn "Проверено %d значений. Максимальный допустимый модуль расхождения 10⁻⁷." compared
