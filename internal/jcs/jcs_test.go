package jcs

import "testing"

func TestTransform(t *testing.T) {
	cases := map[string]string{
		`{"b":1,"a":[true,null,"x\u000a"]}`: `{"a":[true,null,"x\n"],"b":1}`,
		`{"n":1.5e2,"m":-7,"o":0,"p":100}`:  `{"m":-7,"n":150,"o":0,"p":100}`,
		`{"\u20ac":1,"\r":2,"1":3}`:         "{\"\\r\":2,\"1\":3,\"€\":1}",
		`"<&>"`:                             `"<&>"`,
		`-0`:                                `0`,
	}
	for in, want := range cases {
		got, err := Transform([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if string(got) != want {
			t.Errorf("Transform(%s) = %s, want %s", in, got, want)
		}
	}
}
