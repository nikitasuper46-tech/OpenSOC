// Матрицы OpenSOC. Индексы в программе начинаются с нуля.
open System
open System.IO

let alternatives =
    [ for host in ["Wazuh"; "OSSEC"] do
          for sensor in ["Suricata"; "Zeek"; "Snort"] -> host + " + " + sensor ]
let criteria = [ for j in 1..7 -> $"K{j}" ]
let ids = [0..5]
let pairs indices = [ for i in indices do for j in indices do if i<j then yield i,j ]
let dot x y = List.map2 (*) x y |> List.sum : decimal
let normalise (xs: decimal list) = let s = List.sum xs in xs |> List.map (fun x -> x/s)
let expand (x: decimal list) i =
    let h,s = i/3,i%3
    [ x[h]; x[2+h]; x[4+s]; x[7+s] ]

// Таблица 11, HLC, ALC, NPC, ISC. Уровни таблицы 1 упорядочены от 1 до 9.
let header = "id;HLC_Wazuh;HLC_OSSEC;ALC_Wazuh;ALC_OSSEC;NPC_Suricata;NPC_Zeek;NPC_Snort;ISC_Suricata;ISC_Zeek;ISC_Snort"
let readRatings count path =
    let lines = File.ReadAllLines path |> Array.filter (String.IsNullOrWhiteSpace >> not)
    if Array.isEmpty lines || lines[0] <> header then failwith $"Проверьте заголовок {path}"
    let data =
        lines[1..] |> Array.toList |> List.map (fun line ->
            let cells = line.Split(';') |> Array.toList |> List.map _.Trim()
            if cells.Length <> 11 || cells.Head = "" then failwith $"Нужно 10 оценок и код в {path}"
            cells.Head, (cells.Tail |> List.map (fun s ->
                match Int32.TryParse s with
                | true,x when x>=1 && x<=9 -> decimal x
                | _ -> failwith $"Пропуск или неверная оценка у {cells.Head}. Нужны целые баллы 1–9.")))
    if data.Length <> count || (data |> List.distinctBy fst).Length <> count then failwith $"Требуется {count} разных кодов."
    data
let surveyPath = Environment.GetEnvironmentVariable "OPENSOC_SURVEY"
let primary = not (String.IsNullOrWhiteSpace surveyPath)
let panel =
    if primary then
        let data = readRatings 4 surveyPath
        if (data |> List.map fst |> List.sort) <> ["E1";"E2";"E3";"E4"] then
            failwith "Для отдельной книги нужны четыре заполненные анкеты E1–E4."
        data |> List.sortBy fst
    else
        let data = readRatings 4 (Path.Combine(__SOURCE_DIRECTORY__, "groups.csv"))
        if List.map fst data <> ["G1";"G2";"G3";"G4"] then failwith "Проверьте порядок групп G1–G4."
        data
let experts = [0..3]
let names, responses = List.unzip panel

// Нормализованные записи до индексации. Количество за сутки, байт на запись.
let hosts = 50m
let budget = 200m
let streams =
    [ "Система",hosts*2000m,800m; "Приложения",hosts*500m,800m; "Тревоги",1000m,1000m
      "Соединения",60000m,400m; "DNS",30000m,500m; "HTTP",25000m,800m ]
let megabytes = streams |> List.map (fun (_,count,bytes) -> count*bytes/1_000_000m)
let mask i =
    let channels = [5;6;3].[i%3]
    [for j in 1..6 -> if j<=channels then 1m else 0m]
let raw i = [List.sum (mask i); dot (mask i) megabytes; if i<3 then 0m else hosts]
let quantities i =
    let q = raw i
    [q[0]/6m; max 0m (1m-q[1]/budget); 1m-q[2]/hosts]

// Веса HLC, ALC, NPC, ISC из таблицы 10 нормированы внутри экспертного блока.
let priorities = [64m;45m;56m;61m]
let localWeights = normalise priorities
let nominalBase = (localWeights |> List.map ((*) 0.6m)) @ [0.20m;0.10m;0.10m]
let nominal =
    [nominalBase
     normalise [10m;10m;10m;10m;40m;10m;10m]
     normalise [10m;10m;10m;10m;10m;40m;10m]]
let probabilities = [0.55m;0.25m;0.20m]
let threshold = 0.80m
let trust = 0.5m
let pessimism = 0.6m
let unit b = (b-1m)/8m
let meanRows x = List.transpose x |> List.map List.average
let aggregate opinions =
    let mean = meanRows opinions
    ids |> List.map (fun i -> (expand mean i |> List.map unit) @ quantities i)
let directScores = aggregate responses
let utility matrix w = matrix |> List.map (dot w)
let direct = utility directScores nominalBase
let individual =
    responses |> List.map (fun row -> ids |> List.map (fun i ->
        dot priorities (expand row i |> List.map unit) / List.sum priorities))
// Средний ранг каждой связки. Вклад ties = sum(t^3 - t).
let ranksOf (xs: decimal list) =
    xs |> List.map (fun x ->
        let count f = xs |> List.filter f |> List.length |> decimal
        count ((<) x) + (1m + count ((=) x))/2m)
// Метод Евланова и Кутузова применяется к четырём матрицам рангов отдельно.
// Каждая строка — один источник, ранг 1 соответствует лучшей оценке.
let criterionMatrix opinions j =
    [for row in opinions -> [for i in ids -> (expand row i).[j]]]
let stepError a b = List.map2 (fun x y -> abs(x-y)) a b |> List.max
let rankMean matrix c = List.transpose matrix |> List.map (dot c)
let step matrix c =
    let y = rankMean matrix c
    matrix |> List.map (dot y) |> normalise
let solve matrix =
    let rec loop history =
        let prev = List.head history
        let current = step matrix prev
        if stepError prev current < 0.00000001m then List.rev (current::history)
        elif history.Length >= 1000 then failwith "Нет сходимости весов источников"
        else loop (current::history)
    loop [normalise (List.replicate (List.length matrix) 1m)]

let dimensions = [0..3]
let criterionRanks opinions =
    [for j in dimensions -> criterionMatrix opinions j |> List.map ranksOf]
let separate = criterionRanks responses
let iterations = List.map solve separate
let competence = List.map List.last iterations
let groupRanks matrices =
    matrices |> List.map (fun m -> rankMean m (List.last (solve m))) |> List.transpose
let joint = groupRanks separate
// Сначала ориентируем ранги и затраты на минимум, охват на максимум.
// Размах ноль означает постоянный критерий. Его исключаем и из весов, и из правил.
let prepare ranks =
    let columns = List.map2 (@) ranks (List.map raw ids) |> List.transpose
    let spans = columns |> List.map (fun a -> List.max a - List.min a)
    let oriented =
        columns |> List.mapi (fun j xs ->
            let top = List.max xs
            if j=4 then xs else xs |> List.map (fun x -> top-x))
    let scale xs =
        let bottom = List.min xs
        let width = List.max xs - bottom
        xs |> List.map (fun x -> if width=0m then 0m else (x-bottom)/width)
    let rescale weights =
        List.map2 (fun w width -> if width=0m then 0m else w) weights spans |> normalise
    List.map scale oriented |> List.transpose, List.map rescale nominal, spans
let scores,weights,spans = prepare joint
let active = [for j in 0..6 do if spans[j]>0m then yield j]
let baseWeights = weights.Head
let baseValues = utility scores baseWeights
let scorePanel opinions =
    let x,w,_ = criterionRanks opinions |> groupRanks |> prepare
    utility x w.Head
let ranks = List.map ranksOf individual
let sums = ranks |> List.transpose |> List.map List.sum
let ties xs = xs |> List.countBy id |> List.sumBy (fun (_,t) -> decimal(t*t*t-t))
let concordance (matrix:decimal list list) =
    let n,m = decimal ids.Length,decimal matrix.Length
    let totals = matrix |> List.transpose |> List.map List.sum
    let d = m*m*(pown n 3-n)-m*(matrix |> List.sumBy ties)
    if d=0m then None
    else Some(12m*(totals |> List.sumBy (fun x -> pown (x - List.average totals) 2))/d)
let kendall = concordance ranks
let centered xs = let mean = List.average xs in xs |> List.map (fun x -> x-mean)
let rho (matrix:decimal list list) a b =
    let x,y = centered matrix[a], centered matrix[b]
    let d = sqrt(float(dot x x * dot y y))
    if d=0.0 then None else Some(decimal (float (dot x y)/d))
let spearman = rho ranks
let pairsAlt = pairs ids
let preferences (matrix:decimal list list) =
    pairsAlt |> List.map (fun (i,j) -> matrix |> List.map (fun u -> decimal (sign (u[i]-u[j]))))
let votes = preferences individual
// Для кососимметричных матриц достаточно верхних треугольников.
let distanceSums matrix =
    let signs = preferences matrix
    [for e in experts -> signs |> List.sumBy (fun p -> p |> List.sumBy (fun x -> abs(p[e]-x)))]
let comparisons =
    [for j in dimensions -> criterionMatrix responses j] @ [individual]
    |> List.map (fun x -> distanceSums x, concordance (List.map ranksOf x))
let points =
    ids |> List.map (fun i ->
        List.map2 (fun (a,b) v ->
            let s = decimal (sign (List.sum v))
            if i=a then (1m+s)/2m elif i=b then (1m-s)/2m else 0m) pairsAlt votes |> List.sum)

let dominates x y = List.forall2 (>=) x y && List.exists2 (>) x y
let pareto = ids |> List.filter (fun i -> not (scores |> List.exists (fun x -> dominates x scores[i])))
let scenarios = weights |> List.map (utility scores)
let omitCriterion j =
    let w = baseWeights |> List.mapi (fun k a -> if j=k then 0m else a) |> normalise
    utility scores w
let noAlerts = omitCriterion 3
let blend s t = List.map2 (fun x y -> (1m-t)*x + t*y) baseValues scenarios[s]
let leaveOut e = scorePanel (List.removeAt e responses)
let greenfield = baseValues |> List.mapi (fun i u -> (u-baseWeights[6]*scores[i][6])/(1m-baseWeights[6]))
let winners xs =
    let top = List.max xs
    xs |> List.indexed |> List.choose (fun (i,x) -> if x=top then Some $"A{i+1}" else None) |> String.concat ", "

// Проверка шкалы. В этих трёх алгоритмах x — баллы, r — только в контрольном расчёте по рангам.
let ballots = [for j in dimensions -> criterionMatrix responses j]
let rykov multiply matrix =
    let rec loop history =
        let prev = List.head history
        let y = rankMean matrix prev
        let update c row =
            let delta = 1m / (0.01m + List.sum (List.map2 (fun a b -> abs(a-b)) y row))
            if multiply then c*delta else c+delta
        let next = List.map2 update prev matrix |> normalise
        if stepError next prev <= 0.001m then List.rev (next::history)
        elif history.Length >= 10000 then failwith "Метод Рыкова не сошёлся."
        else loop (next::history)
    loop [normalise (List.replicate (List.length matrix) 1m)]
let methods = [solve; rykov false; rykov true]
let runs = [for j in dimensions -> [for run in methods -> run ballots[j]]]
let meanRanks = separate |> List.map (List.transpose >> List.map List.sum)
let sourceWeights = [0.2m;0.3m;0.3m;0.2m]
let rawMethods =
    [List.replicate 4 (List.replicate 4 0.25m); List.replicate 4 sourceWeights] @
    [for k in 0..2 -> [for j in dimensions -> List.last runs[j].[k]]]
let groupScores =
    [for cs in rawMethods ->
        List.map2 rankMean ballots cs |> List.transpose]
let expertValues = groupScores |> List.map (List.map (dot localWeights))
let fixedValues =
    expertValues |> List.map (List.mapi (fun i a -> 0.6m*unit a + dot [0.2m;0.1m;0.1m] (quantities i)))
let columnTotal (rr:decimal list list) = List.transpose rr |> List.map List.sum |> centered |> List.sumBy (fun x -> x*x)

// Все упорядоченные разбиения: новый объект входит в имеющийся класс или образует новый.
let rec weakOrders n =
    if n=0 then [[]] else
    [for order in weakOrders (n-1) do
        let size = List.max (0::order)
        for k in 1..size do yield k::order
        for k in 1..size+1 do yield k::(order |> List.map (fun v -> if v>=k then v+1 else v))]
let orderSigns (r:int list) = [|for i,j in pairsAlt -> sign(r[j]-r[i])|]
let allOrders = lazy (weakOrders 6 |> List.map (fun r -> r,orderSigns r))
let signRow (xs:decimal list) = [|for i,j in pairsAlt -> sign(xs[i]-xs[j])|]
let distance (a:int array) (b:int array) =
    let mutable d=0
    for i in 0..a.Length-1 do d<-d+abs(a[i]-b[i])
    d
let median (input:int array list) =
    let costs = allOrders.Value |> List.map (fun (r,v) -> List.sumBy (distance v) input, r)
    let best = costs |> List.map fst |> List.min
    best, [for d,r in costs do if d=best then yield r]
let bySource = lazy [for e in experts -> median [for m in ballots -> signRow m[e]]]
let byQuestion = lazy [for m in ballots -> median (List.map signRow m)]
let overall = lazy (
    // Полный расчёт второго этапа однозначен, если на первом нет нескольких минимумов.
    if bySource.Value |> List.exists (fun (_,rs) -> rs.Length<>1) then None
    else Some(median [for _,rs in bySource.Value -> orderSigns rs.Head]))
// Нулевая модель сохраняет общие компоненты. По сети переставляем целые пары,
// по узловым критериям — две тройки. Вероятности считаются по всем различным исходам.
let rec combinations = function
    | [] -> [[]]
    | row::tail -> let rest = combinations tail in [for x in row do for ys in rest -> x::ys]
let layouts j (r:decimal list) =
    if j<2 then [r;r[3..] @ r[..2]] |> List.distinct
    else
        [for a in 0..2 do for b in 0..2 do if a<>b then yield [for k in [0;3] do for s in [a;b;3-a-b] -> r[k+s]]] |> List.distinct
let permutation j =
    let r = separate[j]
    let t = columnTotal r
    let trials = List.map (layouts j) r |> combinations
    let hits = trials |> List.filter (fun m -> columnTotal m>=t) |> List.length
    hits,trials.Length
let pairP j e f =
    let rr = separate[j]
    let stat xs = abs(dot (centered rr[e]) (centered xs))
    let outcomes = layouts j rr[f]
    rho rr e f |> Option.map (fun _ ->
        decimal (List.filter (fun row -> stat row >= stat rr[f]) outcomes |> List.length) / decimal outcomes.Length)

// Выбор при определённости. Метрика из темы 1 — квадрат взвешенного расстояния.
let metric x =
    let weighted = List.map2 (*) baseWeights x
    let squares a = List.sumBy (fun z -> z*z) a
    let retained = [for j in active -> weighted[j]]
    let prod = active |> List.fold (fun acc j -> acc*(float x[j] ** float baseWeights[j])) 1.
    [squares (List.map2 (-) baseWeights weighted); squares weighted
     List.max retained - List.min retained; decimal prod]
let metrics = List.map metric scores
let lexOrder = [4;3;2;5;6]
let lexicographic tolerance =
    List.scan (fun candidates j ->
        let top = candidates |> List.map (fun i -> scores[i].[j]) |> List.max
        candidates |> List.filter (fun i -> scores[i].[j]>=top-tolerance)) ids lexOrder

// Сценарии внешней нагрузки. Узловые события остаются целиком. Сетевые классы
// при перегрузке прореживаются с одной долей для каждого класса (модель архива).
let levels = [1m;2m;3m]
let hostVolume = megabytes |> List.take 2 |> List.sum
let traffic i k =
    let q = raw i
    let network = k*(q[1]-hostVolume)
    let fraction = if network=0m then 1m else min 1m ((budget-hostVolume)/network)
    [hostVolume+network;fraction;(2m+(q[0]-2m)*fraction)/6m;max 0m (1m-(hostVolume+network)/budget)]
let flow = [for i in ids -> levels |> List.map (traffic i)]
let feature j = [for row in flow -> [for s in row -> s[j]]]
let volume,retention,payoffs,reserve = feature 0,feature 1,feature 2,feature 3
let expectation = dot probabilities
let guaranteed = List.min
let hodges u = trust*expectation u+(1m-trust)*guaranteed u
let ideal = List.transpose payoffs |> List.map List.max
let regrets = payoffs |> List.map (List.map2 (-) ideal)
let risk =
    payoffs |> List.map (fun u ->
        let mean = expectation u
        let var = expectation [for v in u -> pown (v-mean) 2]
        let modal = probabilities |> List.findIndex ((=) (List.max probabilities))
        [mean;decimal(sqrt(float var));expectation [for v in u -> if v>=threshold then 1m else 0m];u[modal]])
let decisions =
    List.map2 (fun u r ->
        [List.min u;List.max r;pessimism*List.min u+(1m-pessimism)*List.max u;hodges u])
        payoffs regrets
let reducers = [expectation;guaranteed;hodges]
let local i reduce =
    let x = scores[i]
    [x[2];x[3];reduce payoffs[i];reduce reserve[i];x[6]]
let localResults = [for i in ids -> [for f in reducers -> local i f]]
let multi = localResults |> List.map (List.map (dot baseWeights[2..]))
let admissible = ids |> List.filter (fun i -> List.min payoffs[i]>=4m/6m)

// Треугольная свёртка в приближении по трём точкам и система Мамдани.
let triangular x =
    [for delta in [-0.1m;0m;0.1m] ->
        (1m+delta)*dot baseWeights [for z in x -> min 1m (max 0m (z+delta))]]
let triangles = scores |> List.map triangular
let aggregated i js =
    let w = [for j in js -> baseWeights[j]]
    dot (normalise w) [for j in js -> scores[i].[j]]
let inputs i = aggregated i [0..4],aggregated i [5;6]
let firing (q,r) = [min (1m-q) (1m-r);max (min q (1m-r)) (min (1m-q) r);min q r]
let membership t = [max 0m (1m-2m*t);1m-abs(2m*t-1m);max 0m (2m*t-1m)]
let envelope strengths t = List.map2 min strengths (membership t) |> List.max
let centroid count strengths =
    let terms = [for k in 0..count do
                    let t=decimal k/decimal count
                    let w=if k=0 || k=count then 0.5m else 1m
                    yield t,w*envelope strengths t]
    let xx,yy=List.unzip terms
    if List.sum yy=0m then failwith "Нет активных правил"
    dot xx yy / List.sum yy
let fuzzy = [for i in ids do
                let q,r=inputs i
                let strengths=firing(q,r)
                yield [q;r] @ strengths @ [centroid 200 strengths]]

// Сводные матрицы главы 3. При сравнении результатов не округляем оценки.
let sourceMatrix = List.transpose (List.map2 (@) joint (List.map raw ids))
let savageMatrix =
    sourceMatrix |> List.mapi (fun j xs -> if j=4 then xs else List.map (fun v -> List.max xs-v) xs)
let flag b = if b then 1m else 0m
let selected choices = [for i in ids -> flag (List.contains i choices)]
let optimum maxWanted candidates (xs:decimal list) =
    let ys = candidates |> List.map (fun i -> xs[i])
    let best = if maxWanted then List.max ys else List.min ys
    candidates |> List.filter (fun i -> abs(xs[i]-best)<=1e-10m)
let principleLabels =
    ["Сумма";"Идеал";"Антиидеал";"Парето";"Равенство";"Квазиравенство";"Произведение";"Главная цель";"Лексикографический";"С уступкой"]
let principles =
    let met j = List.map (fun (v:decimal list) -> v[j]) metrics
    let feasible = ids |> List.filter (fun i -> (raw i).[1]<=budget && (raw i).[2]=0m)
    [optimum true ids baseValues; optimum false ids (met 0); optimum true ids (met 1); pareto
     ids |> List.filter (fun i -> metrics[i].[2]=0m)
     ids |> List.filter (fun i -> metrics[i].[2]<=0.22m)
     optimum true ids (met 3)
     if feasible.IsEmpty then [] else optimum true feasible (List.map (fun i -> (raw i).[0]) ids)
     List.last (lexicographic 0m); List.last (lexicographic 0.35m)]
let countSelections (choices:int list list) = List.map selected choices |> List.transpose |> List.map List.sum
let informative = principles |> List.filter (fun r -> not r.IsEmpty && r.Length<ids.Length)
let ruleTotals = countSelections informative
let riskMeasures (yy:decimal list list) =
    let maxValues = List.transpose yy |> List.map List.max
    let modal = probabilities |> List.findIndex ((=) (List.max probabilities))
    [for y in yy do
        let avg = expectation y
        let sd = decimal (sqrt (float (expectation [for v in y -> pown (v-avg) 2])))
        let low,high = List.min y,List.max y
        let regret = List.map2 (-) maxValues y |> List.max
        yield [avg;sd;expectation [for v in y -> flag(v>=threshold)];y[modal];low;regret
               pessimism*low+(1m-pessimism)*high;hodges y]]
let riskBlocks = [riskMeasures payoffs; riskMeasures reserve]
let singleRules = ["Ожидание";"СКО";"Порог";"Мода";"Вальд";"Сэвидж";"Гурвиц";"Ходжес–Леман"]
let singleWinners = [for m in riskBlocks -> [for k,y in List.indexed (List.transpose m) -> optimum (k<>1 && k<>5) ids y]]
let bySituation rows =
    [for first,last in [0,3;4,5;6,7] -> countSelections (List.skip first rows |> List.take (last-first+1))]

// Сетка универсального критерия. Веса β относятся к ветви Гурвица (тема 2, с. 41).
type Trial =
    { Situation:int; Beta:decimal; A1:decimal; A2:decimal
      Local:decimal list list; Sum:decimal list; Distance:decimal list
      BySum:int list; ByIdeal:int list }
let parameterSets =
    let grid = [for k in 0..10 -> decimal k/10m]
    [for a in grid do yield 1,0m,a,0m
     for h in grid do yield 2,1m,0m,h
     for b in grid[1..9] do for a in grid do for h in grid do yield 3,b,a,h]
let trial (s,b,a,h) =
    let reduced j (y:decimal list) i =
        let m = riskBlocks[j].[i]
        let q = (1m-a)*m[0] - a*m[1]
        let g = (1m-h)*List.max y + h*m[4]
        (1m-b)*q + b*g
    let z = [for i in ids ->
                [scores[i].[2];scores[i].[3];reduced 0 payoffs[i] i;reduced 1 reserve[i] i;scores[i].[6]]]
    let best = admissible |> List.map (fun i -> z[i]) |> List.transpose |> List.map List.max
    let w = baseWeights[2..]
    let sums = [for y in z -> dot w y]
    let dist = [for y in z -> List.map2 (-) best y |> List.map2 (*) w |> List.sumBy (fun v -> v*v)]
    { Situation=s; Beta=b; A1=a; A2=h; Local=z; Sum=sums; Distance=dist
      BySum=optimum true admissible sums; ByIdeal=optimum false admissible dist }
let trials = lazy (List.map trial parameterSets)
let frequencyBySituation =
    lazy [for s in 1..3 do
              let group = trials.Value |> List.filter (fun t -> t.Situation=s)
              for f in [(fun t -> t.BySum);(fun t -> t.ByIdeal)] do
                  yield countSelections (List.map f group)]
