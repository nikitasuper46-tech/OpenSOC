// Отдельный опрос E1–E4. Без аргументов скрипт работает локально.
// https://developers.google.com/workspace/forms/api/reference/rest/v1/forms
open System
open System.IO
open System.Net.Http
open System.Net.Http.Headers
open System.Text
open System.Text.Json
open System.Text.Json.Nodes
open System.Text.RegularExpressions

let header = File.ReadLines(Path.Combine(__SOURCE_DIRECTORY__,"survey-template.csv")) |> Seq.head
let codes = [|"E1";"E2";"E3";"E4"|]
let fields =
    [| "Выданный код"
       "Системные журналы · Wazuh"; "Системные журналы · OSSEC"
       "Журналы приложений · Wazuh"; "Журналы приложений · OSSEC"
       "Анализ пакетов · Suricata"; "Анализ пакетов · Zeek"; "Анализ пакетов · Snort"
       "Полезность тревог · Suricata"; "Полезность тревог · Zeek"; "Полезность тревог · Snort" |]
let title = "OpenSOC · обнаружение вторжений"
let description = "Учебный SOC наблюдает 50 узлов и один сетевой сегмент. Оцените пригодность компонента для анализа журналов, пакетов или тревог. 1 — крайне низкая, 3 — низкая, 5 — средняя, 7 — высокая, 9 — крайне высокая. Если недостаточно данных, пропустите вопрос. Ответы учитываются по кодам."
let requests =
    [|yield box {|updateFormInfo={|info={|description=description|};fields="description"|}|}
      yield box {|updateSettings={|settings={|emailCollectionType="DO_NOT_COLLECT"|};fields="emailCollectionType"|}|}
      for i,label in Array.indexed fields do
          let q =
              if i=0 then
                  let choices = codes |> Array.map (fun v -> {|value=v|})
                  let choice = dict ["type",box "RADIO";"options",box choices]
                  box {|required=true;choiceQuestion=choice|}
              else box {|required=false;scaleQuestion={|low=1;high=9;lowLabel="Крайне низкая";highLabel="Крайне высокая"|}|}
          let item = {|title=label;questionItem={|question=q|}|}
          yield box {|createItem={|item=item;location={|index=i|}|}|}|]
let parse (s:string) = JsonNode.Parse s
let children (node:JsonNode) (key:string) =
    if isNull node[key] then Seq.empty else node[key].AsArray() :> seq<JsonNode>
let request (suffix:string) (payload:obj option) =
    let token = Environment.GetEnvironmentVariable "OPENSOC_FORMS_TOKEN"
    if String.IsNullOrWhiteSpace token then failwith "Задайте OPENSOC_FORMS_TOKEN для Google Forms API."
    use client = new HttpClient()
    client.DefaultRequestHeaders.Authorization <- AuthenticationHeaderValue("Bearer",token)
    let url = "https://forms.googleapis.com/v1/forms"+suffix
    use response =
        match payload with
        | None -> client.GetAsync(url).GetAwaiter().GetResult()
        | Some data ->
            use content = new StringContent(JsonSerializer.Serialize(data),Encoding.UTF8,"application/json")
            client.PostAsync(url,content).GetAwaiter().GetResult()
    let body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    if not response.IsSuccessStatusCode then failwith $"Google Forms API, HTTP {int response.StatusCode}. {body}"
    parse body
let validId (s:string) = Regex.IsMatch(s,@"^[A-Za-z0-9_-]+$")
let create () =
    let saved = Path.Combine(__SOURCE_DIRECTORY__,".survey-form-id")
    let id =
        if File.Exists saved then File.ReadAllText(saved).Trim()
        else
            let doc = request "?unpublished=true" (Some (box {|info={|title=title|}|}))
            let id = string doc["formId"]
            File.WriteAllText(saved,id)
            id
    if not (validId id) then failwith "Проверьте код формы"
    let form = request ("/"+id) None
    if Seq.isEmpty (children form "items") then
        request ("/"+id+":batchUpdate") (Some (box {|requests=requests|})) |> ignore
    printfn "https://docs.google.com/forms/d/%s/edit" id
let writeCsv (form:JsonNode) (responses:seq<JsonNode>) =
    let questions =
        children form "items"
        |> Seq.choose (fun item ->
            if isNull item["questionItem"] then None
            else Some(string item["title"],string item["questionItem"].["question"].["questionId"]))
        |> dict
    let ids = fields |> Array.map (fun field -> questions[field])
    let answers = Collections.Generic.Dictionary<string,string>()
    for reply in responses do
        let readAnswer (key:string) =
            let ans = reply["answers"].[key]
            if isNull ans then failwith "Есть незаполненная анкета. Уточните пропущенную оценку."
            string ans["textAnswers"].["answers"].[0].["value"]
        let row = Array.map readAnswer ids
        let code = row[0]
        if not (Array.contains code codes) || answers.ContainsKey code then failwith "Повторный или неизвестный код анкеты"
        if row[1..] |> Array.exists (fun x -> not (Regex.IsMatch(x,"^[1-9]$"))) then failwith $"Проверьте оценки {code}"
        answers.Add(code,String.concat ";" row)
    let lines = [|for k in codes -> if answers.ContainsKey k then answers[k] else failwith $"Нет анкеты {k}"|]
    printfn "%s" header
    Array.iter (printfn "%s") lines
let rec responses id (token:string) = seq {
    let path = "/"+id+"/responses"+(if token="" then "" else "?pageToken="+Uri.EscapeDataString token)
    let page = request path None
    yield! children page "responses"
    if not (isNull page["nextPageToken"]) then yield! responses id (string page["nextPageToken"]) }
match fsi.CommandLineArgs[1..] with
| [|"create"|] -> create()
| [|"export";id|] when validId id -> writeCsv (request ("/"+id) None) (responses id "")
| [|"import";form;data|] -> writeCsv (parse (File.ReadAllText form)) (children (parse (File.ReadAllText data)) "responses")
| [|"preview"|] -> printfn "%s" (JsonSerializer.Serialize {|requests=requests|})
| [||] -> printfn "%s\n%s\n%s" title description (String.concat "\n" fields)
| _ -> failwith "Survey.fsx [preview | create | export FORM_ID | import form.json responses.json]"
