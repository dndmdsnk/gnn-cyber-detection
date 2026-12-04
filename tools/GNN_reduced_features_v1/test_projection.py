import unittest
import numpy as np
from reduced_features import project_arrays,SCHEMA
class ProjectionTests(unittest.TestCase):
 def test_removed_features_and_node_means(self):
  a=np.arange(225,dtype=np.float32).reshape(3,75)
  edges=np.array([[0,0,1],[1,2,2]])
  e,x=project_arrays(a,edges,4)
  self.assertEqual(e.shape,(3,52));self.assertEqual(x.shape,(4,106))
  np.testing.assert_allclose(x[0,2:54],e[:2].mean(axis=0))
  np.testing.assert_allclose(x[2,54:],e[1:].mean(axis=0))
  np.testing.assert_array_equal(x[3],np.zeros(106))
  changed=a.copy();changed[:,sorted(set(range(75))-set(SCHEMA['retained_indices']))]+=10000
  e2,x2=project_arrays(changed,edges,4)
  np.testing.assert_array_equal(e,e2);np.testing.assert_array_equal(x,x2)
 def test_indicator_removed(self):
  self.assertNotIn('Flow Bytes/s__missing',SCHEMA['edge_features'])
  self.assertIn('Flow Packets/s__missing',SCHEMA['edge_features'])
 def test_bad_shape_rejected(self):
  with self.assertRaises(ValueError):project_arrays(np.zeros((1,52)),np.array([[0],[1]]),2)
if __name__=='__main__':unittest.main()
