// The words a page may hand out. A phrase may end up in a letter kept with a will, so words that could hurt a family are
// never drawn. They are still accepted when typed, so every phrase already in use goes on working.
import { WORDS } from '../../packages/sdk/src/wordlist'
const UNKIND = new Set(`
afterlife agony ambush anguished arson ashes backstab bloating blustery bonehead boozy buckshot cannon cardiac
cauterize cesspool chaos cheating chokehold choking coma cruelly cruelness cruelty crummy crushed crushing crying curse
dagger daredevil debtor decay deceased deceit deceiver deceiving defraud delusion demise demote deplete deport
depravity deranged despair devouring dictator dinginess dingy dirtiness disarray disaster disgrace disloyal dismay
dismount disown divorcee dreadful dreary drool drown egomaniac eldercare elderly emptier emptiness engraved engraver
enrage enslave entomb estranged evil expire filth frail frighten frightful germicide glaucoma gore gory graveness
graves graveyard greedily greedy grief grievance grieving grievous grimacing grimy groin handgun hangnail hangover
hardship hate hatred haunt hazard helpless imprison jailbird jailbreak jailer jailhouse lethargic lustfully lustily
lustiness lusty lying maggot maimed manhood mold mourner mournful nastily neglector nemesis neuter nuclear nuclei
obituary obnoxious opium ovary overkill pacemaker panic paralyses paralysis paralyze paramedic parasite parasitic
pauper pelvis penniless perish phobia poison prison pureblood pyromania racism rage rash reburial regress relapse
remorse revenge riot robbing rotten rotting ruined sadden savage scam scared scary sedate sedation sedative sinner
skeletal skeleton skinhead skinless skinning skintight slain sludge smell smuggler smuggling snitch spookily spooky
stench stinking stinky stole stool strangle stupor sufferer suffering sulk sullen surgery surgical theft thong thrash
throbbing tragedy traitor trash undead underage undying unhappy unisexual unkind unloved unlucky unnerve unsterile
untrue unwanted unworthy uproar uselessly vagabond vagrancy vagrantly vanish venomous viper virus wasting widow wimp
wince womanhood womb wound wrath wreckage wrecker wrecking zombie
`.trim().split(/\s+/))
export const GIVEN = WORDS.filter((x) => !UNKIND.has(x))
/** One word, drawn evenly from GIVEN. */
export const word = () => { const top = Math.floor(4294967296 / GIVEN.length) * GIVEN.length; let x; do x = crypto.getRandomValues(new Uint32Array(1))[0]; while (x >= top); return GIVEN[x % GIVEN.length] }
