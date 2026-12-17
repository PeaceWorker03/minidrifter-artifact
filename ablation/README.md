<h1 align="center">Ablation Study</h1>

<h2>Experimental Design</h2>

<p>We compare the full configuration of <b>MiniDrifter</b> (E0) with seven ablation variants (E1–E7) to assess the contributions of progressive perturbation and adaptive execution repair (Sections 4.5 and 4.6). Table 1 lists the strategies enabled in each configuration.</p>

<p><b>Component Definition.</b> We use <em>P</em> to denote progressive perturbation and <em>R</em> to denote adaptive execution repair. The three repair strategies are request reconstruction (<em>R</em><sub>1</sub>), predecessor re-execution (<em>R</em><sub>2</sub>), and local authentication repair (<em>R</em><sub>3</sub>).</p>

<p><b>Basic Perturbation Strategy.</b> In E1 and E3, we replace <em>P</em> with a non-adaptive random baseline. For numeric inputs, the baseline randomly selects a value adjacent to the original observed value. This selection rule remains fixed across attempts. E1 retains all three repair strategies, whereas E3 disables them.</p>

<p><b>Controlled Experimental Settings.</b> We follow the RQ1 setup described in Section 6.1 and reuse its stratified sample of 419 WeChat mini programs from eight functional categories. The RQ1 ground truth comprises 356 manually confirmed RR-Drift propagation threats in 162 of these mini programs. Across all configurations, we hold the RPGraph-based static analysis (Sections 4.3 and 4.4), the resulting candidate chains, and the threat-confirmation criteria (Section 3.2) fixed. We vary only the dynamic validation strategies.</p>

<p><b>Ablation Configurations.</b> E0 is the full system evaluated in RQ1 (Section 6.2.1). E1–E3 disable <em>P</em>, <em>R</em>, or both, respectively. E4–E6 disable <em>R</em><sub>1</sub>, <em>R</em><sub>2</sub>, or <em>R</em><sub>3</sub>, respectively. E7 retains <em>P</em> and uses <em>R</em><sub>1</sub> as its sole repair strategy.</p>

<h3 align="center">Table 1. Ablation configurations of MiniDrifter</h3>

| ID | Configuration | *P* | *R*<sub>1</sub> | *R*<sub>2</sub> | *R*<sub>3</sub> |
| --- | --- | :---: | :---: | :---: | :---: |
| **E0** | **Full** | ✅ | ✅ | ✅ | ✅ |
| E1 | w/o *P* | ❌ | ✅ | ✅ | ✅ |
| E2 | w/o *R* | ✅ | ❌ | ❌ | ❌ |
| E3 | w/o *P* and *R* | ❌ | ❌ | ❌ | ❌ |
| E4 | w/o *R*<sub>1</sub> | ✅ | ❌ | ✅ | ✅ |
| E5 | w/o *R*<sub>2</sub> | ✅ | ✅ | ❌ | ✅ |
| E6 | w/o *R*<sub>3</sub> | ✅ | ✅ | ✅ | ❌ |
| E7 | *P* + *R*<sub>1</sub> only | ✅ | ✅ | ❌ | ❌ |

<p align="center"><sub>✅ enabled &nbsp;&nbsp; ❌ disabled</sub></p>

<h2>Evaluation Metrics</h2>

<p>Following RQ1, Table 2 reports the number of affected mini programs identified and the threat-level counts of true positives (TP), false positives (FP), and false negatives (FN), together with precision, recall, and F1-score. Figure 1 reports the verification success rate (VSR) at the candidate-chain level and normalized execution depth (Depth). It also shows total API calls, mean perturbation and repair counts per mini program, and mean and cumulative execution times. Cumulative time is the sum of per-program execution times across all 419 mini programs, which can exceed elapsed time under parallel execution. <b>Boldface highlights the main comparisons and does not indicate statistical significance.</b></p>

<h3 align="center">Table 2. Detection effectiveness across ablation configurations</h3>

| Configuration | Affected<br>apps | TP | FP | FN | Prec.<br>(%) | Recall<br>(%) | F1<br>(%) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **E0 Full** | **157** | **345** | 6 | **11** | 98.3 | **96.9** | **97.6** |
| E1 w/o *P* | 59 | 110 | 3 | 246 | 97.3 | **30.9** | 46.9 |
| E2 w/o *R* | 96 | 184 | 4 | 172 | 97.9 | **51.7** | 67.6 |
| E3 w/o *P* and *R* | 58 | 108 | 2 | 248 | 98.2 | **30.3** | 46.4 |
| E4 w/o *R*<sub>1</sub> | 95 | 181 | 5 | 175 | 97.3 | **50.8** | 66.8 |
| E5 w/o *R*<sub>2</sub> | 139 | 289 | 7 | 67 | 97.6 | **81.2** | 88.7 |
| E6 w/o *R*<sub>3</sub> | 149 | 319 | 5 | 37 | 98.5 | **89.6** | 93.8 |
| E7 *P* + *R*<sub>1</sub> only | 124 | 257 | 5 | 99 | 98.1 | **72.2** | 83.2 |

<h2>Execution effectiveness and cost</h2>

<p align="center">
  <img src="ablation.png" alt="Execution effectiveness and cost across the eight ablation configurations" width="100%"/>
</p>
<p align="center"><em>Figure 1.</em> Execution effectiveness and cost across the eight ablation configurations.<br><a href="ablation.pdf"><b>Open the PDF</b></a></p>

<h2>Impact of progressive perturbation and adaptive repair</h2>

<p>Table 2 and Figure 1 show that disabling <em>P</em> (E1) reduces recall from 96.9% to 30.9%, VSR from 77.9% to 21.1%, and depth from 83.6% to 28.7%. E1 incurs only 27,093 API calls and takes 5.1 minutes per mini program, despite a perturbation count close to that of the full configuration. The lower cost is consistent with premature termination of candidate chains rather than improved validation efficiency. When both <em>P</em> and <em>R</em> are disabled (E3), recall, VSR, and depth are nearly identical to those of E1 (30.3%, 20.8%, and 28.4%, respectively). By contrast, retaining <em>P</em> without adaptive repair (E2) increases recall to 51.7%, VSR to 44.7%, and depth to 51.3%. The recall gain associated with <em>R</em> is 45.2 percentage points when <em>P</em> is enabled (E0 vs. E2), compared with only 0.6 percentage points when <em>P</em> is disabled (E1 vs. E3). The larger gain with <em>P</em> enabled is consistent with the complementary roles of the two components described in Sections 4.5 and 4.6.</p>

<h2>Contributions of individual adaptive repair strategies</h2>

<p>Disabling request reconstruction (E4) reduces recall to 50.8%, VSR to 44.4%, and depth to 51.1%, closely matching E2 (51.7%, 44.7%, and 51.3%). The observed similarity highlights the central contribution of <em>R</em><sub>1</sub> within the repair component. Disabling predecessor re-execution (E5) or local authentication repair (E6) instead yields substantially higher recall (81.2% and 89.6%) and execution depth (72.6% and 78.2%) than E4, but both configurations remain inferior to the full system. As described in Section 4.6, these strategies address distinct categories of incidental workflow-state and local authentication-context failures, respectively. The results suggest complementary contributions to reducing false negatives. They do not establish a strict dependency among the strategies.</p>

<p>The partial configuration E7 (<em>P</em> + <em>R</em><sub>1</sub> only) increases recall relative to E2 by 20.5 percentage points (51.7% to 72.2%), and increases VSR and depth to 57.2% and 65.3%, respectively. Nevertheless, it remains 24.7 percentage points below E0 in recall and incurs the highest aggregate API-call count (100,753), repair count (13.4 per mini program), and mean runtime (21.3 minutes). E5 and E6 also take longer than E0, averaging 18.3 and 17.2 minutes per mini program, respectively, compared with 15.6 minutes for E0. The full configuration thus combines higher recall with lower mean runtime than E5–E7. Attributing the additional cost to specific failures would require per-chain execution records.</p>

<blockquote>
<p><b>Overall.</b> E0 achieves the highest recall, F1-score, VSR, and depth, while precision stays above 97% across the eight configurations. The ablation results indicate that progressive perturbation and adaptive repair jointly contribute to detection coverage, with the three repair strategies providing complementary benefits.</p>
</blockquote>
