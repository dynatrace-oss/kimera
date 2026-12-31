package settle

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func podLogOptions(since metav1.Time) *corev1.PodLogOptions {
	return &corev1.PodLogOptions{SinceTime: &since}
}

func noiseMap(name, value string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "noise-" + name, Namespace: noiseNamespace}, Data: map[string]string{"value": value}}
}
