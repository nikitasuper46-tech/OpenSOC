// Вставьте в отдельный проект script.google.com. Функции не отправляют приглашений.
const surveyKey = 'OPENSOC_FORM_ID';
const fields = [
  'Системные журналы · Wazuh', 'Системные журналы · OSSEC',
  'Журналы приложений · Wazuh', 'Журналы приложений · OSSEC',
  'Анализ пакетов · Suricata', 'Анализ пакетов · Zeek', 'Анализ пакетов · Snort',
  'Полезность тревог · Suricata', 'Полезность тревог · Zeek', 'Полезность тревог · Snort'
];
const csvHeader = 'id;HLC_Wazuh;HLC_OSSEC;ALC_Wazuh;ALC_OSSEC;NPC_Suricata;NPC_Zeek;NPC_Snort;ISC_Suricata;ISC_Zeek;ISC_Snort';
function createSurvey() {
  const props = PropertiesService.getScriptProperties();
  const id = props.getProperty(surveyKey);
  if (id) {
    console.log(FormApp.openById(id).getEditUrl());
    return;
  }
  const form = FormApp.create('OpenSOC · обнаружение вторжений', false);
  props.setProperty(surveyKey, form.getId());
  form.setDescription('Учебный SOC наблюдает 50 узлов и один сетевой сегмент. Оцените пригодность каждого компонента для указанной задачи. Для журналов учитывайте удобство анализа записей, для пакетов — анализа трафика, для тревог — полезность при разборе инцидента. 1 — крайне низкая, 3 — низкая, 5 — средняя, 7 — высокая, 9 — крайне высокая. Если недостаточно данных, пропустите вопрос. Ответы нужны для курсовой работы и публикуются по кодам.');
  form.setCollectEmail(false);
  form.addMultipleChoiceItem().setTitle('Выданный код').setChoiceValues(['E1','E2','E3','Author']).setRequired(true);
  for (const field of fields) {
    form.addScaleItem().setTitle(field).setBounds(1,9).setLabels('Крайне низкая','Крайне высокая');
  }
  console.log(form.getEditUrl());
}
function exportSurvey() {
  const id = PropertiesService.getScriptProperties().getProperty(surveyKey);
  const responses = FormApp.openById(id).getResponses();
  const records = {};
  for (const response of responses) {
    const answers = {};
    for (const item of response.getItemResponses()) {
      answers[item.getItem().getTitle()] = item.getResponse();
    }
    const code = answers['Выданный код'];
    if (records[code]) throw Error('Несколько анкет с кодом ' + code + '. Уточните верную анкету.');
    const values = fields.map(field => Number(answers[field]));
    if (!values.every(x => Number.isInteger(x) && x >= 1 && x <= 9)) throw Error('Неполная анкета ' + code);
    records[code] = [code, ...values].join(';');
  }
  const lines = ['E1','E2','E3'].map(code => {
    if (!records[code]) throw Error('Нет анкеты ' + code);
    return records[code];
  });
  if (records.Author) lines.push(records.Author);
  console.log([csvHeader, ...lines].join('\n'));
}
