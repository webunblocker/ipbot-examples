#!/bin/bash
# IPBot API cURL Examples
# https://ipbot.com/docs

BASE_URL="https://api.ipbot.com"

echo "=== Auto-detect your IP ==="
curl -s "$BASE_URL/" | jq

echo ""
echo "=== Lookup specific IP (8.8.8.8) ==="
curl -s "$BASE_URL/8.8.8.8" | jq

echo ""
echo "=== Query parameter style ==="
curl -s "$BASE_URL/api?ip=1.1.1.1" | jq

echo ""
echo "=== Health check ==="
curl -s "$BASE_URL/health" | jq

echo ""
echo "=== Extract specific fields ==="
curl -s "$BASE_URL/8.8.8.8" | jq '{
  ip: .ip,
  country: .location.country,
  city: .location.city,
  asn: .network.asn,
  org: .network.org,
  risk_score: .security.risk_score,
  is_datacenter: .security.is_datacenter
}'

echo ""
echo "=== Check if high risk (score >= 50) ==="
RISK=$(curl -s "$BASE_URL/8.8.8.8" | jq '.security.risk_score')
if [ "$RISK" -ge 50 ]; then
  echo "High risk: score = $RISK"
else
  echo "Low risk: score = $RISK"
fi

echo ""
echo "=== Batch lookup (parallel) ==="
IPS="8.8.8.8 1.1.1.1 208.67.222.222"
for ip in $IPS; do
  curl -s "$BASE_URL/$ip" | jq -c '{ip: .ip, org: .network.org, risk: .security.risk_score}' &
done
wait

echo ""
echo "=== Error handling ==="
curl -s "$BASE_URL/invalid-ip" | jq

echo ""
echo "=== Response headers ==="
curl -sI "$BASE_URL/8.8.8.8" | grep -E "^(X-|Content-Type)"
