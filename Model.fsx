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
let author = readRatings 1 (Path.Combine(__SOURCE_DIRECTORY__, "author.csv"))
let groups = readRatings 4 (Path.Combine(__SOURCE_DIRECTORY__, "groups.csv"))
let surveyPath = Environment.GetEnvironmentVariable "OPENSOC_SURVEY"
let primary = not (String.IsNullOrWhiteSpace surveyPath)
let panel =
    if primary then
        let n = File.ReadAllLines surveyPath |> Array.filter (String.IsNullOrWhiteSpace >> not) |> Array.length
        let data = if n=4 then readRatings 3 surveyPath @ author else readRatings 4 surveyPath
        if (data |> List.map fst |> List.sort) <> ["Author";"E1";"E2";"E3"] then
            failwith "Укажите E1, E2, E3 и при необходимости Author."
        data
    else (List.take 3 groups) @ author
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
let baseWeights = (localWeights |> List.map ((*) 0.6m)) @ [0.20m;0.10m;0.10m]
let weights =
    [baseWeights
     normalise [10m;10m;10m;10m;40m;10m;10m]
     normalise [10m;10m;10m;10m;10m;40m;10m]]
let probabilities = [0.55m;0.25m;0.20m]
let threshold = 0.70m
let concession = 0.05m
let pessimism = 0.6m
let unit b = (b-1m)/8m
let meanRows x = List.transpose x |> List.map List.average
let aggregate opinions =
    let mean = meanRows opinions
    ids |> List.map (fun i -> (expand mean i |> List.map unit) @ quantities i)
let scores = aggregate responses
let utility matrix w = matrix |> List.map (dot w)
let baseValues = utility scores baseWeights
let individual =
    responses |> List.map (fun row -> ids |> List.map (fun i ->
        dot priorities (expand row i |> List.map unit) / List.sum priorities))
let competence =
    let avg = meanRows responses
    responses |> List.map (fun x ->
        1m - (List.map2 (fun a b -> abs(a-b)) x avg |> List.average) / 8m) |> normalise
let adjusted =
    responses |> List.transpose |> List.map (dot competence) |> List.singleton
    |> aggregate |> fun m -> utility m baseWeights

// Средний ранг каждой связки. Вклад ties = sum(t^3 - t).
let ranksOf (xs: decimal list) =
    xs |> List.map (fun x ->
        let count f = xs |> List.filter f |> List.length |> decimal
        count ((<) x) + (1m + count ((=) x))/2m)
let ranks = List.map ranksOf individual
let sums = ranks |> List.transpose |> List.map List.sum
let ties xs = xs |> List.countBy id |> List.sumBy (fun (_,t) -> decimal(t*t*t-t))
let kendall =
    let n,m = decimal ids.Length,decimal ranks.Length
    let d = m*m*(pown n 3-n)-m*(ranks |> List.sumBy ties)
    if d=0m then None
    else Some(12m*(sums |> List.sumBy (fun x -> pown (x - List.average sums) 2))/d)
let centered xs = let mean = List.average xs in xs |> List.map (fun x -> x-mean)
let spearman a b =
    let x,y = centered ranks[a], centered ranks[b]
    let d = sqrt(float(dot x x * dot y y))
    if d=0.0 then None else Some(decimal (float (dot x y)/d))
let pairsAlt = pairs ids
let votes =
    pairsAlt |> List.map (fun (i,j) -> individual |> List.map (fun u -> decimal (sign (u[i]-u[j]))))
let points =
    ids |> List.map (fun i ->
        List.map2 (fun (a,b) v ->
            let s = decimal (sign (List.sum v))
            if i=a then (1m+s)/2m elif i=b then (1m-s)/2m else 0m) pairsAlt votes |> List.sum)

let dominates x y = List.forall2 (>=) x y && List.exists2 (>) x y
let pareto = ids |> List.filter (fun i -> not (scores |> List.exists (fun x -> dominates x scores[i])))
let scenarios = weights |> List.map (utility scores)
let payoffs = List.transpose scenarios
let ideal = List.map List.max scenarios
let regrets = payoffs |> List.map (List.map2 (-) ideal)
let risk =
    payoffs |> List.map (fun u ->
        [u[2]; dot probabilities u; dot probabilities (u |> List.map (fun x -> if x>=threshold then 1m else 0m))])
let decisions =
    List.map2 (fun u r ->
        [List.min u; List.average u; List.max r; pessimism*List.min u+(1m-pessimism)*List.max u])
        payoffs regrets

// В первом блоке — обнаружение и охват, во втором — расход ресурсов.
let groupValue i indices (w:decimal list) =
    let pick (values:decimal list) = indices |> List.map (fun j -> values[j])
    dot (pick scores[i]) (pick w) / List.sum (pick w)
let blocks = [[0..4];[5;6]]
let byBlock i indices = List.map (groupValue i indices) weights
let guarantees k = ids |> List.map (fun i -> byBlock i blocks[k] |> List.min)
let quality,cost = guarantees 0, guarantees 1
let cutoff = List.max quality - concession
let best = scores |> List.transpose |> List.map List.max
let distances =
    scores |> List.map (fun x ->
        let gaps = List.map2 (-) best x
        weights |> List.map (fun w -> List.map2 (*) w gaps |> List.max) |> List.max)
let members = scores |> List.map (List.map (fun x -> min 1m (max 0m ((x-0.25m)/0.55m))))
let fuzzy =
    members |> List.map (fun x ->
        let detection = List.min x[..4]
        let resources = min x[5] x[6]
        let high = min detection resources
        let medium = max (min detection (1m-resources)) (min (1m-detection) resources)
        let low = min (1m-detection) (1m-resources)
        [dot baseWeights x; high; medium; low; (high+0.5m*medium)/(high+medium+low)])
let blend s t = List.map2 (fun x y -> (1m-t)*x + t*y) baseValues scenarios[s]
let leaveOut e = utility (aggregate (List.removeAt e responses)) baseWeights
let greenfield = baseValues |> List.mapi (fun i u -> (u-baseWeights[6]*scores[i][6])/(1m-baseWeights[6]))
let winners xs =
    let top = List.max xs
    xs |> List.indexed |> List.choose (fun (i,x) -> if x=top then Some $"A{i+1}" else None) |> String.concat ", "

// Проверка зависимости от выбора трёх из четырёх опубликованных групп.
let comparePanels =
    [ for e in experts do
        let ratings = (List.removeAt e groups @ author) |> List.map snd
        yield utility (aggregate ratings) baseWeights ]
let publishedOnly = utility (aggregate (List.map snd groups)) baseWeights
