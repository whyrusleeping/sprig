Summary of results/sat_cms_64-192.log, results/sat_cms_224-256.log.

| n = m | solved | <= 1 s | <= 10 s | <= 100 s | <= 1000 s | median time (s) | log2 median | max time (s) | other preimage |
|---|---|---|---|---|---|---|---|---|---|
| 64 | 20/20 | 20 | 20 | 20 | 20 | 0.060 | -4.06 | 0.2 | 14 |
| 80 | 20/20 | 20 | 20 | 20 | 20 | 0.230 | -2.12 | 0.5 | 12 |
| 96 | 20/20 | 15 | 20 | 20 | 20 | 0.415 | -1.27 | 1.5 | 17 |
| 112 | 20/20 | 4 | 20 | 20 | 20 | 1.875 | 0.91 | 5.8 | 11 |
| 128 | 20/20 | 0 | 8 | 20 | 20 | 11.985 | 3.58 | 47.7 | 16 |
| 144 | 20/20 | 1 | 5 | 17 | 20 | 18.240 | 4.19 | 252.3 | 14 |
| 160 | 20/20 | 0 | 2 | 12 | 19 | 90.270 | 6.50 | 2878.8 | 14 |
| 176 | 20/20 | 0 | 0 | 1 | 9 | 1502.125 | 10.55 | 6469.2 | 19 |
| 192 | 13/20 | 0 | 0 | 1 | 7 | 3035.830 | 11.57 | timeout | 11 |
| 224 | 0/16 | 0 | 0 | 0 | 0 | inf | unreached | timeout | 0 |
| 256 | 0/16 | 0 | 0 | 0 | 0 | inf | unreached | timeout | 0 |

Local slope of log2(median time) per unit of n: 64-80: 0.121, 80-96: 0.053, 96-112: 0.136, 112-128: 0.167, 128-144: 0.038, 144-160: 0.144, 160-176: 0.254, 176-192: 0.063

| model for log2(median s) | fit over n | b | residual sum of squares | predicted log2(seconds) at n = 4096 | predicted log2 median at n = 224 | predicted log2 median at n = 256 |
|---|---|---|---|---|---|---|
| a + b n | 64..192 | 0.1243 | 4.82 | 497 | 15.25 | 19.23 |
| a + b n / log2 n | 64..192 | 1.0863 | 5.87 | 354 | 14.75 | 18.35 |
| a + b sqrt(n) | 64..192 | 2.7094 | 9.20 | 146 | 13.64 | 16.44 |

n = 224: 0 of 16 solved; earliest observed timeout 14411 s (log2 13.81).

n = 256: 0 of 16 solved; earliest observed timeout 14410 s (log2 13.81).
